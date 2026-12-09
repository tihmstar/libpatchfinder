//
//  kernelpatchfinder64_iOS10.cpp
//  libpatchfinder
//
//  Created by erd on 26.11.26.
//

#include <libgeneral/macros.h>

#include "kernelpatchfinder64_iOS10.hpp"
#include "../../include/libpatchfinder/OFexception.hpp"
#include "../all64.h"
#include "sbops64.h"

using namespace tihmstar;
using namespace patchfinder;
using namespace libinsn;
using namespace arm64;

std::vector<patch> kernelpatchfinder64_iOS10::get_AOP_fw_signature_patch(){
    UNCACHEPATCHES;
    loc_t str = 0;
    bool skiBranch = true;
    try {str = findstr("AppleSPUFirmwareService: invalid AOP firmware",false); skiBranch = true;} catch (...) {}
    if (!str) try {str = findstr("Image4: Payload hash check failed",false); skiBranch = false;} catch (...) {}
    assure(str);
    while (_vmem->deref(--str) & 0xFF)
        ;
    str++;
    debug("str=0x%016llx",str);

    loc_t ref = find_literal_ref(str);
    debug("ref=0x%016llx",ref);
    
    auto iter = _vmem->getIter(ref);
    
    while ((--iter).supertype() != libinsn::arm64::insn::sut_branch_imm)
        ;
    
    loc_t tgt = iter;
    debug("tgt=0x%016llx",tgt);
    
    if (iter() == insn::cbz) {
        //skip if skip
    }else if (iter() == insn::cbnz){
        //invert skipbranch
        skiBranch = !skiBranch;
    }else{
        reterror("Unexpected insn");
    }

    if (skiBranch) {
        pushINSN(insn::new_general_nop(iter));
    }else{
        pushINSN(insn::new_immediate_b(iter, iter().imm()));
    }

    RETCACHEPATCHES;
}
