//
//  kernelpatchfinder64_iOS11.hpp
//  libpatchfinder
//
//  Created by erd on 30.11.26.
//

#ifndef kernelpatchfinder64_iOS11_hpp
#define kernelpatchfinder64_iOS11_hpp

#include "kernelpatchfinder64_iOS10.hpp"

namespace tihmstar {
namespace patchfinder {
    class kernelpatchfinder64_iOS11 : public kernelpatchfinder64_iOS10{
    public:
        using kernelpatchfinder64_iOS10::kernelpatchfinder64_iOS10;
        
        /*
            iPhone8,2 (and newer?) fix panic("AppleSPUFirmwareService: invalid AOP firmware")
         */
        virtual std::vector<patch> get_AOP_fw_signature_patch() override;
    };
}
}
#endif /* kernelpatchfinder64_iOS11_hpp */
