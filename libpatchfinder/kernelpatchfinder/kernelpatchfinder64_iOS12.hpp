//
//  kernelpatchfinder64_iOS12.hpp
//  liboffsetfinder64
//
//  Created by tihmstar on 22.01.21.
//  Copyright © 2021 tihmstar. All rights reserved.
//

#ifndef kernelpatchfinder64_iOS12_hpp
#define kernelpatchfinder64_iOS12_hpp

#include "kernelpatchfinder64_iOS11.hpp"

namespace tihmstar {
namespace patchfinder {
    class kernelpatchfinder64_iOS12 : public kernelpatchfinder64_iOS11{
    public:
        using kernelpatchfinder64_iOS11::kernelpatchfinder64_iOS11;
        
        /*
            Provides a set patches to disable codesignature checks
         */
        virtual std::vector<patch> get_codesignature_patches() override;
        
        virtual std::vector<patch> get_mount_patch() override;
        
        virtual std::vector<patch> get_sandbox_patch() override;
        
        virtual std::vector<patch> get_no_nonce_entanglement_patch() override;

        virtual std::vector<patch> get_always_get_task_allow_patch() override;
    };
}
}

#endif /* kernelpatchfinder64_iOS12_hpp */
