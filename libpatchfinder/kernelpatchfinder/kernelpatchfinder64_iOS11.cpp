//
//  kernelpatchfinder64_iOS11.cpp
//  libpatchfinder
//
//  Created by erd on 30.11.26.
//

#include <libgeneral/macros.h>

#include "kernelpatchfinder64_iOS11.hpp"
#include "../../include/libpatchfinder/OFexception.hpp"
#include "../all64.h"
#include "sbops64.h"

using namespace tihmstar;
using namespace patchfinder;
using namespace libinsn;
using namespace arm64;

std::vector<patch> kernelpatchfinder64_iOS11::get_AOP_fw_signature_patch(){
    UNCACHEPATCHES;
    bool skiBranch = true;
    loc_t str = findstr("Image4: Payload hash check failed",false);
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
    
    if (iter() == insn::cbz || iter() == insn::cbnz) {
        //take the branch
        if (iter() == insn::cbz && iter().rt() == 0){
            /*
                iPhone8,2 iOS 11.3
                We are jumping to function out so we need to return success
             */
            pushINSN(insn::new_immediate_movz(iter-1, 0, 0, 0));
        }
        skiBranch = false;
    }else if (iter() == insn::b){
        ++iter;
        loc_t bref = find_branch_ref(iter, -0x400);
        debug("bref=0x%016llx",bref);
        iter = bref;
        skiBranch = true;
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
