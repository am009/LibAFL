/*
   LibAFL - Coverage-Aware Tokens LLVM pass
   --------------------------------------------------

   Based on autotokens-pass.cc by Dongjia Zhang <toka@aflplus.plus>

   This pass extracts tokens (integer constants, string constants from
   strcmp/memcmp calls) per basic block, and associates them with a
   per-BB bitmap. At runtime, when a BB is first reached, the
   corresponding tokens can be added to the dictionary.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at:

     http://www.apache.org/licenses/LICENSE-2.0

*/

#include <stdio.h>
#include <stdlib.h>
#ifndef _WIN32
  #include <unistd.h>
  #include <sys/time.h>
#else
  #include <io.h>
#endif
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <ctype.h>

#include <list>
#include <string>
#include <fstream>
#include <set>
#include <vector>
#include <map>

#include "common-llvm.h"

// The max length of a token
#define MAX_AUTO_EXTRA 32

#include <iostream>

using namespace llvm;

namespace {

class CoverageAwareTokensPass
    : public PassInfoMixin<CoverageAwareTokensPass> {
 public:
  CoverageAwareTokensPass() {}

  PreservedAnalyses run(Module &M, ModuleAnalysisManager &MAM);

 private:
  // Collect tokens for a single basic block.
  // Returns true if any tokens were found.
  bool collectTokensForBB(BasicBlock &BB, Module &M,
                          DenseMap<Value *, std::string *> &valueMap,
                          std::vector<std::string> &bb_tokens);
};

}  // namespace

extern "C" ::llvm::PassPluginLibraryInfo LLVM_ATTRIBUTE_WEAK
llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "CoverageAwareTokensPass", "v0.1",
          /* lambda to insert our pass into the pass pipeline. */
          [](PassBuilder &PB) {
            PB.registerOptimizerLastEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel OL
#if LLVM_VERSION_MAJOR >= 20
                   ,
                   ThinOrFullLTOPhase Phase
#endif
                ) { MPM.addPass(CoverageAwareTokensPass()); });
          }};
}

bool CoverageAwareTokensPass::collectTokensForBB(
    BasicBlock &BB, Module &M, DenseMap<Value *, std::string *> &valueMap,
    std::vector<std::string> &bb_tokens) {
  for (auto &IN : BB) {
    CallInst *callInst = nullptr;
    CmpInst  *cmpInst = nullptr;

    if ((cmpInst = dyn_cast<CmpInst>(&IN))) {
      Value       *op = cmpInst->getOperand(1);
      ConstantInt *ilen = dyn_cast<ConstantInt>(op);

      if (ilen && ilen->uge(0xffffffffffffffff) == false) {
        uint64_t val2 = 0, val = ilen->getZExtValue();
        uint32_t len = 0;
        if (val > 0x10000 && val < 0xffffffff) { len = 4; }
        if (val > 0x100000001 && val < 0xffffffffffffffff) { len = 8; }

        if (len) {
          auto c = cmpInst->getPredicate();

          switch (c) {
            case CmpInst::FCMP_OGT:
            case CmpInst::FCMP_OLE:
            case CmpInst::ICMP_SLE:
            case CmpInst::ICMP_SGT:
              if ((len == 4 && (val & 80000000)) ||
                  (len == 8 && (val & 8000000000000000))) {
                if ((val & 0xffff) != 1) { val2 = val - 1; }
                break;
              }
              // fall through
            case CmpInst::FCMP_UGT:
            case CmpInst::FCMP_ULE:
            case CmpInst::ICMP_UGT:
            case CmpInst::ICMP_ULE:
              if ((val & 0xffff) != 0xfffe) val2 = val + 1;
              break;

            case CmpInst::FCMP_OLT:
            case CmpInst::FCMP_OGE:
            case CmpInst::ICMP_SLT:
            case CmpInst::ICMP_SGE:
              if ((len == 4 && (val & 80000000)) ||
                  (len == 8 && (val & 8000000000000000))) {
                if ((val & 0xffff) != 1) val2 = val - 1;
                break;
              }
              // fall through
            case CmpInst::FCMP_ULT:
            case CmpInst::FCMP_UGE:
            case CmpInst::ICMP_ULT:
            case CmpInst::ICMP_UGE:
              if ((val & 0xffff) != 1) val2 = val - 1;
              break;

            default:
              val2 = 0;
          }

          bb_tokens.push_back(std::string((char *)&val, len));
          if (val2) {
            bb_tokens.push_back(std::string((char *)&val2, len));
          }
        }
      }
    }

    if ((callInst = dyn_cast<CallInst>(&IN))) {
      bool   isStrcmp = true;
      bool   isMemcmp = true;
      bool   isStrncmp = true;
      bool   isStrcasecmp = true;
      bool   isStrncasecmp = true;
      bool   isIntMemcpy = true;
      bool   isStdString = true;
      bool   addedNull = false;
      size_t optLen = 0;

      Function *Callee = callInst->getCalledFunction();
      if (!Callee) continue;
      if (callInst->getCallingConv() != llvm::CallingConv::C) continue;
      std::string FuncName = Callee->getName().str();
      isStrcmp &= !FuncName.compare("strcmp");
      isMemcmp &=
          (!FuncName.compare("memcmp") || !FuncName.compare("bcmp"));
      isStrncmp &= !FuncName.compare("strncmp");
      isStrcasecmp &= !FuncName.compare("strcasecmp");
      isStrncasecmp &= !FuncName.compare("strncasecmp");
      isIntMemcpy &= !FuncName.compare("llvm.memcpy.p0i8.p0i8.i64");
      isStdString &=
          ((FuncName.find("basic_string") != std::string::npos &&
            FuncName.find("compare") != std::string::npos) ||
           (FuncName.find("basic_string") != std::string::npos &&
            FuncName.find("find") != std::string::npos));

      if (!isStrcmp && !isMemcmp && !isStrncmp && !isStrcasecmp &&
          !isStrncasecmp && !isIntMemcpy && !isStdString)
        continue;

      FunctionType *FT = Callee->getFunctionType();

      isStrcmp &=
          FT->getNumParams() == 2 && FT->getReturnType()->isIntegerTy(32) &&
          FT->getParamType(0) == FT->getParamType(1) &&
          FT->getParamType(0) ==
              IntegerType::getInt8Ty(M.getContext())->getPointerTo(0);
      isStrcasecmp &=
          FT->getNumParams() == 2 && FT->getReturnType()->isIntegerTy(32) &&
          FT->getParamType(0) == FT->getParamType(1) &&
          FT->getParamType(0) ==
              IntegerType::getInt8Ty(M.getContext())->getPointerTo(0);
      isMemcmp &= FT->getNumParams() == 3 &&
                  FT->getReturnType()->isIntegerTy(32) &&
                  FT->getParamType(0)->isPointerTy() &&
                  FT->getParamType(1)->isPointerTy() &&
                  FT->getParamType(2)->isIntegerTy();
      isStrncmp &=
          FT->getNumParams() == 3 && FT->getReturnType()->isIntegerTy(32) &&
          FT->getParamType(0) == FT->getParamType(1) &&
          FT->getParamType(0) ==
              IntegerType::getInt8Ty(M.getContext())->getPointerTo(0) &&
          FT->getParamType(2)->isIntegerTy();
      isStrncasecmp &=
          FT->getNumParams() == 3 && FT->getReturnType()->isIntegerTy(32) &&
          FT->getParamType(0) == FT->getParamType(1) &&
          FT->getParamType(0) ==
              IntegerType::getInt8Ty(M.getContext())->getPointerTo(0) &&
          FT->getParamType(2)->isIntegerTy();
      isStdString &= FT->getNumParams() >= 2 &&
                     FT->getParamType(0)->isPointerTy() &&
                     FT->getParamType(1)->isPointerTy();

      if (!isStrcmp && !isMemcmp && !isStrncmp && !isStrcasecmp &&
          !isStrncasecmp && !isIntMemcpy && !isStdString)
        continue;

      Value *Str1P = callInst->getArgOperand(0),
            *Str2P = callInst->getArgOperand(1);
      std::string Str1, Str2;
      StringRef   TmpStr;
      bool        HasStr1;
      getConstantStringInfo(Str1P, TmpStr);

      if (TmpStr.empty()) {
        HasStr1 = false;
      } else {
        HasStr1 = true;
        Str1 = TmpStr.str();
      }

      bool HasStr2;
      getConstantStringInfo(Str2P, TmpStr);
      if (TmpStr.empty()) {
        HasStr2 = false;
      } else {
        HasStr2 = true;
        Str2 = TmpStr.str();
      }

      if (!HasStr2) {
        auto *Ptr = dyn_cast<ConstantExpr>(Str2P);
        if (Ptr && Ptr->getOpcode() == Instruction::GetElementPtr) {
          if (auto *Var = dyn_cast<GlobalVariable>(Ptr->getOperand(0))) {
            if (Var->hasInitializer()) {
              if (auto *Array =
                      dyn_cast<ConstantDataArray>(Var->getInitializer())) {
                HasStr2 = true;
                Str2 = Array->getRawDataValues().str();
              }
            }
          }
        }
      }

      if (isIntMemcpy == true) {
        if (HasStr2 == true) {
          Value       *op2 = callInst->getArgOperand(2);
          ConstantInt *ilen = dyn_cast<ConstantInt>(op2);
          if (ilen) {
            uint64_t literalLength = Str2.length();
            uint64_t optLength = ilen->getZExtValue();
            if (literalLength + 1 == optLength) {
              Str2.append("\0", 1);
            }
            if (optLength > Str2.length()) { optLength = Str2.length(); }
          }
          valueMap[Str1P] = new std::string(Str2);
          continue;
        }
        continue;
      }

      if (!HasStr2) {
        std::string *strng = valueMap[Str2P];
        if (strng && !strng->empty()) {
          Str2 = *strng;
          HasStr2 = true;
        }
      }

      if (!HasStr1) {
        auto Ptr = dyn_cast<ConstantExpr>(Str1P);
        if (Ptr && Ptr->getOpcode() == Instruction::GetElementPtr) {
          if (auto *Var = dyn_cast<GlobalVariable>(Ptr->getOperand(0))) {
            if (Var->hasInitializer()) {
              if (auto *Array =
                      dyn_cast<ConstantDataArray>(Var->getInitializer())) {
                HasStr1 = true;
                Str1 = Array->getRawDataValues().str();
              }
            }
          }
        }
      }

      if (!HasStr1) {
        std::string *strng = valueMap[Str1P];
        if (strng && !strng->empty()) {
          Str1 = *strng;
          HasStr1 = true;
        }
      }

      if (!(HasStr1 ^ HasStr2)) continue;

      std::string thestring;

      if (HasStr1)
        thestring = Str1;
      else
        thestring = Str2;

      optLen = thestring.length();

      if (optLen < 2 || (optLen == 2 && !thestring[1])) { continue; }

      if (isMemcmp || isStrncmp || isStrncasecmp) {
        Value       *op2 = callInst->getArgOperand(2);
        ConstantInt *ilen = dyn_cast<ConstantInt>(op2);

        if (!ilen) {
          op2 = callInst->getArgOperand(1);
          ilen = dyn_cast<ConstantInt>(op2);
        }

        if (ilen) {
          uint64_t literalLength = optLen;
          optLen = ilen->getZExtValue();
          if (optLen > thestring.length()) { optLen = thestring.length(); }
          if (optLen < 2) { continue; }
          if (literalLength + 1 == optLen) {
            thestring.append("\0", 1);
            addedNull = true;
          }
        }
      }

      if (!isMemcmp) {
        if (addedNull == false && thestring[optLen - 1] != '\0') {
          thestring.append("\0", 1);
          optLen++;
        }

        if (!isStdString) {
          size_t offset = thestring.find('\0', 0);
          if (offset + 1 < optLen) optLen = offset + 1;
          thestring = thestring.substr(0, optLen);
        }
      }

      if (optLen != thestring.length()) optLen = thestring.length();
      if (optLen > MAX_AUTO_EXTRA) optLen = MAX_AUTO_EXTRA;
      if (optLen < 3) continue;

      bb_tokens.push_back(thestring.substr(0, optLen));
    }
  }

  return !bb_tokens.empty();
}

PreservedAnalyses CoverageAwareTokensPass::run(Module &M,
                                                ModuleAnalysisManager &MAM) {
  DenseMap<Value *, std::string *> valueMap;
  LLVMContext                     &Ctx = M.getContext();

  setvbuf(stdout, NULL, _IONBF, 0);

  // Global token_bb_id counter
  uint32_t token_bb_id = 0;

  // Map: token_bb_id -> list of tokens
  std::map<uint32_t, std::vector<std::string>> bb_token_map;

  // Declare the external bitmap pointer:
  // extern uint8_t *__libafl_cov_token_map_ptr;
  Type *Int8Ty = IntegerType::getInt8Ty(Ctx);
  Type *Int8PtrTy = Int8Ty->getPointerTo(0);
  Type *Int8PtrPtrTy = Int8PtrTy->getPointerTo(0);

  GlobalVariable *BitmapPtrVar = M.getGlobalVariable("__libafl_cov_token_map_ptr");
  if (!BitmapPtrVar) {
    BitmapPtrVar = new GlobalVariable(
        M, Int8PtrTy, false, GlobalVariable::ExternalLinkage, nullptr,
        "__libafl_cov_token_map_ptr");
  }

  for (auto &F : M) {
    if (isIgnoreFunction(&F)) { continue; }

    for (auto &BB : F) {
      std::vector<std::string> bb_tokens;

      if (collectTokensForBB(BB, M, valueMap, bb_tokens)) {
        // Deduplicate tokens within this BB
        std::sort(bb_tokens.begin(), bb_tokens.end());
        auto last = std::unique(bb_tokens.begin(), bb_tokens.end());
        bb_tokens.erase(last, bb_tokens.end());

        uint32_t this_bb_id = token_bb_id++;
        bb_token_map[this_bb_id] = bb_tokens;

        // Insert instrumentation at BB entry:
        // __libafl_cov_token_map_ptr[this_bb_id] = 1;
        IRBuilder<> IRB(&*BB.getFirstInsertionPt());
        Value      *MapPtr = IRB.CreateLoad(Int8PtrTy, BitmapPtrVar);
        Value      *Addr = IRB.CreateGEP(
            Int8Ty, MapPtr,
            ConstantInt::get(IntegerType::getInt32Ty(Ctx), this_bb_id));
        IRB.CreateStore(ConstantInt::get(Int8Ty, 1), Addr);
      }
    }
  }

  if (token_bb_id == 0) {
    auto PA = PreservedAnalyses::all();
    return PA;
  }

  // Build the ELF section data:
  // [total_token_bbs: u32]
  // For each token BB (by token_bb_id order):
  //   [num_tokens: u16]
  //   For each token:
  //     [token_len: u8]
  //     [token_data: token_len bytes]
  std::vector<uint8_t> section_data;

  // total_token_bbs (u32 LE)
  section_data.push_back((token_bb_id >> 0) & 0xFF);
  section_data.push_back((token_bb_id >> 8) & 0xFF);
  section_data.push_back((token_bb_id >> 16) & 0xFF);
  section_data.push_back((token_bb_id >> 24) & 0xFF);

  for (uint32_t id = 0; id < token_bb_id; id++) {
    auto &tokens = bb_token_map[id];
    uint16_t num_tokens = (uint16_t)tokens.size();

    // num_tokens (u16 LE)
    section_data.push_back((num_tokens >> 0) & 0xFF);
    section_data.push_back((num_tokens >> 8) & 0xFF);

    for (auto &token : tokens) {
      uint8_t token_len = (uint8_t)std::min(token.length(), (size_t)255);
      section_data.push_back(token_len);
      for (uint8_t i = 0; i < token_len; i++) {
        section_data.push_back((uint8_t)token[i]);
      }
    }
  }

  // Create a global variable in the ELF section
  ArrayType *arrayTy =
      ArrayType::get(Int8Ty, section_data.size());
  GlobalVariable *sectionVar = new GlobalVariable(
      M, arrayTy, true, GlobalVariable::WeakAnyLinkage,
      ConstantDataArray::get(
          Ctx, *(new ArrayRef<uint8_t>(section_data.data(), section_data.size()))),
      "libafl_cov_token_data_" + M.getName());
#if defined(__linux__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
    defined(__OpenBSD__) || defined(__DragonFly__)
  sectionVar->setSection("libafl_cov_token");
#elif defined(__APPLE__)
  sectionVar->setSection("__DATA,__libafl_covtok");
#endif

  fprintf(stderr,
          "CoverageAwareTokensPass: instrumented %u basic blocks with tokens\n",
          token_bb_id);

  auto PA = PreservedAnalyses::all();
  return PA;
}
