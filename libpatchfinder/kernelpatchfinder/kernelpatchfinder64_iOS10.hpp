//
//  kernelpatchfinder64_iOS10.hpp
//  libpatchfinder
//
//  Created by erd on 26.11.26.
//

#ifndef kernelpatchfinder64_iOS10_hpp
#define kernelpatchfinder64_iOS10_hpp

#include "kernelpatchfinder64_iOS9.hpp"

namespace tihmstar {
namespace patchfinder {
    class kernelpatchfinder64_iOS10 : public kernelpatchfinder64_iOS9{
    public:
        using kernelpatchfinder64_iOS9::kernelpatchfinder64_iOS9;
        
        /*
            iPhone8,2 (and newer?) iOS 10, fix panic("AppleSPUFirmwareService: invalid AOP firmware")
         */
        virtual std::vector<patch> get_AOP_fw_signature_patch() override;
    };
}
}
#endif /* kernelpatchfinder64_iOS10_hpp */
