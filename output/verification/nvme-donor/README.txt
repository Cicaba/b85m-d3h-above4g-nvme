NVMe driver donor
=================

Official F15 has no NVMe driver at all (all 2581 extracted modules scanned: no "nvme" / "NVM Express"
in ASCII or UTF-16, positive controls passed). The driver was taken from an official Gigabyte BIOS.

Chosen donor : GIGABYTE GA-Z97X-UD5H F10  (Intel 9 series, same firmware core generation as F15)
  download    : https://download1.gigabyte.com/FileList/BIOS/mb_bios_ga-z97x-ud5h_f10.zip
  zip sha256  : 23a0057606e1eb226f509b5e7fa8080e85dc7380c360bd864ae2acb858476176
  BIOS image  : Z97XUD5H.F10  (16 MB full SPI image)
  BIOS sha256 : 4ba70e632fe150946bf4be7c595667f787bf1c888a6984cf4dcd6e7e7e8bebea
  module used : FFS file 634E8DB5-C432-43BE-A653-9CA2922CC458, UI name "Nvme", DXE driver, no dependency section
  PE32 sha256 : 1754d17089d8d6c406473c5e8bff50b99d6bbb8f18e66f7ac47d1c1225f7a8db   (17792 bytes, the file Nvme.efi next to this folder)
  PE timestamp: 0x55BF0F1C (2015-08-03), x64, section/file alignment 0x20, subsystem 11 (runtime driver)

Why this donor
--------------
  donor                    NVMe driver   DXE modules depending on EFI_PCD_PROTOCOL   usable on F15
  GA-B150M-D3H F6          yes           208 of 280 (PcdDxe present in the donor)        no - F15 has no PCD
  GA-X99-UD4 F5 / F12      yes           178 of 246 / 181 of 249                        no - same reason
  GA-Z97X-UD5H F10         yes           0 of 189                                          yes
  F15 itself: 0 of 176 dependency sections depend on the PCD protocol; no PcdDxe module.
  Module builds: DXE core, PciBus and BIOSBLKIO of the Z97X F10 are the same generation as F15
  (sizes within a few bytes), so the calling conventions match. CSMCORE differs a lot
  (273 KB vs 621 KB), which is why the companion module NVMEINT13 was not taken.

What was injected
-----------------
  Only the "Nvme" UEFI driver, rebuilt in the layout of the F15 modules (see 05-nvme-build.txt).
  Not injected: NVMEINT13 (legacy INT13 boot; calls into CSMCORE), NvmeSmm (SMM module),
  and the driver's HII form package (no F15 module uses that mechanism).

  sha256 of the other candidates that were downloaded and examined, for the record:
    mb_bios_ga-b150m-d3h_f6.zip   6037c59671056541bde725f7ac9220aa1f946635981fbc59cae9fc302fea9b28   (B150MD3H.F6 9b258dcf4b7c233c12a3ce7f7b0205eaf8e0dc635a141c8ab3b4c26ec1df149e)
    mb_bios_ga-x99-ud4_f5.zip     1ab108d9df718988d124904b223d60d35edbe47caf592c3a0880a926136babc8
    mb_bios_ga-x99-ud4_f12.zip    035895663e3fba068505b3f0a7f31219355911c7bb3bbfc323813dfd4d936a03

Driver analysis (nvme_analyze.py): every GUID the module references and where it occurs
-----------------------------------------------------------------------------------------
729 target module bodies, 1292 donor module bodies loaded
==============================================================================================================
FILE 71 Nvme
  FFS: guid 634e8db5-c432-43be-a653-9ca2922cc458  type 0x07  attrs 0x40  state 0xF8  size 0x4BF1  header-checksum 82 (valid: True)  data-checksum 0x96
  header bytes: b58d4e6332c4be43a6539ca2922cc45882960740f14b00f8
  top section type 0x01 size 0x4BD9 pad 0
  effective section type 0x10 size 0x4584 pad 0
  effective section type 0x18 size 0x639 pad 3
  effective section type 0x15 size 0xE pad 2
  UI: 'Nvme'
  PE32: 17792 bytes
    machine                  0x8664  (x64)
    characteristics          0x2022  EXECUTABLE_IMAGE
    linker                   0.00
    timeDateStamp            0x55BF0F1C
    addressOfEntryPoint      0x2A0
    baseOfCode               0x2A0
    imageBase                0x180000000
    sectionAlignment         0x20
    fileAlignment            0x20
    sizeOfImage              0x4580
    sizeOfHeaders            0x2A0
    subsystem                11 (EFI_RUNTIME_DRIVER)
    dllCharacteristics       0x0000
    osVersion                0.00
    stack reserve/commit     0x0 / 0x0
    heap reserve/commit      0x0 / 0x0
    dataDirectory[export]    -
    dataDirectory[import]    -
    dataDirectory[resource]  -
    dataDirectory[exception] -
    dataDirectory[certificate] -
    dataDirectory[baseReloc] rva 0x4540 size 0x28
    dataDirectory[debug]     -
    dataDirectory[arch]      -
    dataDirectory[globalPtr] -
    dataDirectory[tls]       -
    dataDirectory[loadConfig] -
    dataDirectory[boundImport] -
    dataDirectory[iat]       -
    dataDirectory[delayImport] -
    dataDirectory[clr]       -
    dataDirectory[reserved]  -
    section .text    vsize 0x369E  vaddr 0x2A0   rawsize 0x36A0  rawptr 0x2A0   flags 0x60000020  code
    section .rdata   vsize 0x2E0   vaddr 0x3940  rawsize 0x2E0   rawptr 0x3940  flags 0x40000040  rdata
    section .data    vsize 0x726   vaddr 0x3C20  rawsize 0x740   rawptr 0x3C20  flags 0xC0000040  data
    section          vsize 0x1C8   vaddr 0x4360  rawsize 0x1E0   rawptr 0x4360  flags 0x40000040  rdata
    section .reloc   vsize 0x28    vaddr 0x4540  rawsize 0x40    rawptr 0x4540  flags 0x42000040  rdata
  GUIDs referenced: 16-byte objects at 36 RIP-relative data addresses (code -> data)
    rva 0x3940 code  552d6e65-0053-0000-4e00-56004d006500                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED']
        reference at 0x16EC:
             16E5: mov      rbx, rcx
             16E8: lea      rcx, [rax + 8]
          >> 16EC: mov      eax, dword ptr [rip + 0x224e]
             16F2: mov      esi, 1
             16F7: mov      dword ptr [rcx], eax
             16F9: movzx    eax, word ptr [rip + 0x2244]
             1700: lea      rbp, [rbx + 0x120]
             1707: lea      r13d, [rsi + 3]
             170B: xor      r12d, r12d
        reference at 0x23C2:
             23BD: test     rbx, rbx
             23C0: je       0x23ef
          >> 23C2: lea      rdx, [rip + 0x1577]
             23C9: mov      rcx, rax
             23CC: call     0x2830
             23D1: test     eax, eax
             23D3: je       0x23e1
             23D5: movabs   rax, 0x8000000000000003
             23DF: jmp      0x23f9
    rva 0x3944 code  00000053-004e-0056-4d00-650020004d00                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED']
        reference at 0x16F9:
             16F2: mov      esi, 1
             16F7: mov      dword ptr [rcx], eax
          >> 16F9: movzx    eax, word ptr [rip + 0x2244]
             1700: lea      rbp, [rbx + 0x120]
             1707: lea      r13d, [rsi + 3]
             170B: xor      r12d, r12d
             170E: mov      word ptr [rcx + 4], ax
             1712: movabs   r14, 0x8000000000000000
             171C: lea      r15d, [rsi + 0x51]
    rva 0x3C30 code  00000001-0000-0000-3fcf-a4af71af304c                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED']
        reference at 0x1C92:
             1C87: mov      rax, qword ptr [rsp + 0x88]
             1C8F: mov      qword ptr [rcx], rax
          >> 1C92: mov      al, byte ptr [rip + 0x1f98]
             1C98: mov      byte ptr [rbx + 0x1078], al
             1C9E: movzx    ecx, byte ptr [rip + 0x1f8b]
             1CA5: mov      rax, qword ptr [rsp + 0x98]
             1CAD: mov      word ptr [rax + 8], cx
             1CB1: mov      rax, qword ptr [rsp + 0x98]
             1CB9: inc      byte ptr [rip + 0x1f71]
        reference at 0x1C9E:
             1C92: mov      al, byte ptr [rip + 0x1f98]
             1C98: mov      byte ptr [rbx + 0x1078], al
          >> 1C9E: movzx    ecx, byte ptr [rip + 0x1f8b]
             1CA5: mov      rax, qword ptr [rsp + 0x98]
             1CAD: mov      word ptr [rax + 8], cx
             1CB1: mov      rax, qword ptr [rsp + 0x98]
             1CB9: inc      byte ptr [rip + 0x1f71]
             1CBF: mov      byte ptr [rax + 0x1c], 1
             1CC3: mov      rax, qword ptr [rsp + 0x98]
    rva 0x3C38 code  afa4cf3f-af71-4c30-a4fb-2910e771f9b0                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED', '5 Setup']
        reference at 0x3D0:
             03C9: mov      r9, qword ptr [rcx + 0x28]
             03CD: mov      r15, rcx
          >> 03D0: lea      rdx, [rip + 0x3861]
             03D7: mov      rcx, rbp
             03DA: call     qword ptr [rax + 0x118]
             03E0: movabs   rsi, 0x8000000000000000
             03EA: test     rsi, rax
             03ED: je       0x3fe
             03EF: movabs   rax, 0x8000000000000007
        reference at 0x674:
             0666: je       0x3ef
             066C: mov      rax, qword ptr [rsp + 0x80]
          >> 0674: lea      rdx, [rip + 0x35bd]
             067B: xor      r9d, r9d
             067E: mov      rcx, qword ptr [rax]
             0681: mov      r8d, dword ptr [rcx + 0x14]
             0685: mov      rax, qword ptr [rsp + 0x80]
             068D: mov      rcx, qword ptr [rax]
             0690: and      r8d, 0xfffffffe
    rva 0x3C48 code  4b215191-9a25-43fd-86b5-74e7af723315                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED']
        reference at 0x6C0:
             06B7: mov      r9, qword ptr [r15 + 0x28]
             06BB: lea      r8, [rsp + 0x38]
          >> 06C0: lea      rdx, [rip + 0x3581]
             06C7: mov      rcx, rbp
             06CA: mov      dword ptr [rsp + 0x28], 2
             06D2: mov      qword ptr [rsp + 0x20], rbp
             06D7: call     qword ptr [rax + 0x118]
             06DD: test     rsi, rax
             06E0: jne      0x701
        reference at 0x6EE:
             06E2: mov      rax, qword ptr [rip + 0x3bff]
             06E9: mov      r8, qword ptr [rsp + 0x38]
          >> 06EE: lea      rdx, [rip + 0x3553]
             06F5: xor      r9d, r9d
             06F8: mov      rcx, rbp
             06FB: call     qword ptr [rax + 0x150]
             0701: mov      rax, qword ptr [rip + 0x3be0]
             0708: mov      r8, qword ptr [r15 + 0x28]
             070C: lea      rdx, [rip + 0x35fd]
    rva 0x3C58 code  d4e79dae-aafc-4382-9540-3e3fa42d4255                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED', '73 NVMEINT13']
        reference at 0x1ABB:
             1AAF: mov      rax, qword ptr [rip + 0x2832]
             1AB6: lea      r8, [rsp + 0x30]
          >> 1ABB: lea      rcx, [rip + 0x2196]
             1AC2: xor      edx, edx
             1AC4: call     qword ptr [rax + 0x140]
             1ACA: movabs   rbp, 0x8000000000000000
             1AD4: test     rbp, rax
             1AD7: jne      0x1ce2
             1ADD: cmp      qword ptr [rsp + 0x30], 0
    rva 0x3C68 code  ec2bd1fd-e3b0-429b-addf-9657935a3684                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED', '72 NvmeSmm']
        reference at 0x9C8:
             09BF: jne      0xa1f
             09C1: mov      rax, qword ptr [rip + 0x3920]
          >> 09C8: lea      rdx, [rip + 0x3299]
             09CF: lea      rcx, [rsp + 0x20]
             09D4: mov      r8d, 0x10
             09DA: call     qword ptr [rax + 0x160]
             09E0: mov      rax, qword ptr [rip + 0x3901]
             09E7: mov      r8d, 8
             09ED: lea      rdx, [rsp + 0x50]
    rva 0x3C78 code  800002f8-0001-0000-9020-008001000000                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED']
        reference at 0x2D8:
             02CC: mov      qword ptr [rsp + 0x20], rax
             02D1: mov      rax, qword ptr [rip + 0x4010]
          >> 02D8: lea      r8, [rip + 0x3999]
             02DF: lea      rdx, [rip + 0x3a0a]
             02E6: lea      rcx, [rip + 0x39b3]
             02ED: call     qword ptr [rax + 0x148]
             02F3: add      rsp, 0x38
             02F7: ret      
             02F8: mov      r11, rsp
    rva 0x3C98 code  00000000-0000-0000-0000-000000000000                                             target: ['0 Descriptor region', '0 FV_MAIN_NESTED', '0 Intel microcode', '0 IntelSaGopDriver'] | donor: ['0 Descriptor region', '0 FV_MAIN_NESTED', '0 Intel microcode', '0 IntelSaGopDriver']
    rva 0x3CA0 code  00000000-0000-0000-67f4-301b8bbfb043                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED']
        reference at 0x2A4:
             02A0: sub      rsp, 0x38
          >> 02A4: and      qword ptr [rip + 0x39f4], 0
             02AC: mov      qword ptr [rip + 0x39e5], rcx
             02B3: call     0x24f4
             02B8: and      qword ptr [rsp + 0x28], 0
             02BE: lea      rax, [rip + 0x3a13]
             02C5: lea      r9, [rip + 0x3a34]
             02CC: mov      qword ptr [rsp + 0x20], rax
        reference at 0x2E6:
             02D8: lea      r8, [rip + 0x3999]
             02DF: lea      rdx, [rip + 0x3a0a]
          >> 02E6: lea      rcx, [rip + 0x39b3]
             02ED: call     qword ptr [rax + 0x148]
             02F3: add      rsp, 0x38
             02F7: ret      
             02F8: mov      r11, rsp
             02FB: push     rbx
             02FC: sub      rsp, 0x70
    rva 0x3CC8 code  80003988-0001-0000-4839-008001000000                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED']
        reference at 0x23E1:
             23D5: movabs   rax, 0x8000000000000003
             23DF: jmp      0x23f9
          >> 23E1: mov      rax, qword ptr [rip + 0x18e0]
             23E8: mov      qword ptr [rbx], rax
             23EB: xor      eax, eax
             23ED: jmp      0x23f9
             23EF: movabs   rax, 0x8000000000000002
             23F9: add      rsp, 0x20
             23FD: pop      rbx
    rva 0x3CD0 code  80003948-0001-0000-ac23-008001000000                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED']
        reference at 0x2496:
             2491: test     rdi, rdi
             2494: jne      0x24a4
          >> 2496: mov      rax, qword ptr [rip + 0x1833]
             249D: mov      qword ptr [rbx], rax
             24A0: xor      eax, eax
             24A2: jmp      0x24df
             24A4: mov      rcx, qword ptr [rsp + 0x30]
             24A9: add      rcx, 0x120
             24B0: mov      rax, qword ptr [rcx]
    rva 0x3CD8 code  800023ac-0001-0000-0024-008001000000                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED']
        reference at 0x2BE:
             02B3: call     0x24f4
             02B8: and      qword ptr [rsp + 0x28], 0
          >> 02BE: lea      rax, [rip + 0x3a13]
             02C5: lea      r9, [rip + 0x3a34]
             02CC: mov      qword ptr [rsp + 0x20], rax
             02D1: mov      rax, qword ptr [rip + 0x4010]
             02D8: lea      r8, [rip + 0x3999]
             02DF: lea      rdx, [rip + 0x3a0a]
             02E6: lea      rcx, [rip + 0x39b3]
    rva 0x3CF0 code  18a031ab-b443-4d1a-a5c0-0c09261e9f71  EFI_DRIVER_BINDING_PROTOCOL                target: ['1 IntelGopDriver', '104 BIOSBLKIO', '105 CsmVideo', '12 PciBus'] | donor: ['0 FV_MAIN_NESTED', '1 IntelGopDriver', '101 LxUndiDxe', '108 IntelGigabitLanx64']
    rva 0x3D00 code  6a7a5cff-e8d9-4f70-bada-75ab3025ce14  EFI_COMPONENT_NAME2_PROTOCOL               target: ['0 IntelSaGopDriver', '1 IntelGopDriver', '105 CsmVideo', '120 AcpiPlatform'] | donor: ['0 FV_MAIN_NESTED', '0 IntelSaGopDriver', '1 IntelGopDriver', '101 LxUndiDxe']
    rva 0x3D10 code  4cf5b200-68b8-4ca5-9eec-b23e3f50029a  EFI_PCI_IO_PROTOCOL                        target: ['1 IntelGopDriver', '102 CSMCORE', '104 BIOSBLKIO', '105 CsmVideo'] | donor: ['0 FV_MAIN_NESTED', '1 IntelGopDriver', '100 OnboardControllerCtrl', '101 LxUndiDxe']
    rva 0x3D20 code  964e5b21-6459-11d2-8e39-00a0c969723b                                             target: ['102 CSMCORE', '104 BIOSBLKIO', '136 AMITSE', '147 TcgDxe'] | donor: ['0 FV_MAIN_NESTED', '109 CSMCORE', '111 BIOSBLKIO', '135 AMITSE']
    rva 0x3D30 code  09576e91-6d3f-11d2-8e39-00a0c969723b  EFI_DEVICE_PATH_PROTOCOL                   target: ['1 IntelGopDriver', '10 Runtime', '102 CSMCORE', '104 BIOSBLKIO'] | donor: ['0 FV_MAIN_NESTED', '1 IntelGopDriver', '10 Runtime', '101 LxUndiDxe']
    rva 0x3D40 code  c68ed8e2-9dc6-4cbd-9d94-db65acc5c332                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED', '113 NvramSmi', '134 SmmCommunicate']
        reference at 0x9A3:
             0998: and      qword ptr [rsp + 0x58], 0
             099E: lea      r8, [rsp + 0x60]
          >> 09A3: lea      rcx, [rip + 0x3396]
             09AA: xor      edx, edx
             09AC: call     qword ptr [rax + 0x140]
             09B2: movabs   rcx, 0x8000000000000000
             09BC: test     rcx, rax
             09BF: jne      0xa1f
             09C1: mov      rax, qword ptr [rip + 0x3920]
    rva 0x3D50 code  0004ff7f-0001-0000-b38f-e87cd74b7946                                             target: ['0 IntelSaGopDriver', '10 Runtime', '100 Slp10', '101 SlpSupport'] | donor: ['0 FV_MAIN_NESTED', '0 IntelSaGopDriver', '10 Runtime', '100 OnboardControllerCtrl']
    rva 0x4290 code  d2b2b828-0826-48a7-b3df-983c006024f0  EFI_STATUS_CODE_RUNTIME_PROTOCOL           target: ['0 IntelSaGopDriver', '10 Runtime', '102 CSMCORE', '11 ReFlash'] | donor: ['0 FV_MAIN_NESTED', '0 IntelSaGopDriver', '10 Runtime', '103 BDRSMM']
    rva 0x42A0 code  6afd2b77-98c1-4acd-a6f9-8a9439de0fb1                                             target: ['0 IntelSaGopDriver', '10 Runtime', '102 CSMCORE', '11 ReFlash'] | donor: ['0 FV_MAIN_NESTED', '0 IntelSaGopDriver', '10 Runtime', '103 BDRSMM']
  PE32 sha256: 1754d17089d8d6c406473c5e8bff50b99d6bbb8f18e66f7ac47d1c1225f7a8db
==============================================================================================================
FILE 73 NVMEINT13
  FFS: guid c9a6de36-fdff-4faf-8343-85d9e3470f43  type 0x07  attrs 0x40  state 0xF8  size 0x10E5  header-checksum A7 (valid: True)  data-checksum 0x8C
  header bytes: 36dea6c9fffdaf4f834385d9e3470f43a78c0740e51000f8
  top section type 0x13 size 0x28 pad 0
  top section type 0x01 size 0x10A5 pad 0
  effective section type 0x13 size 0x28 pad 0
  effective section type 0x10 size 0x1084 pad 0
  effective section type 0x15 size 0x18 pad 0
  DEPEX: 021085008eb19b7d459f70897aba865db9023d1e9adbcb45bb4a853be5387fdb2e2d0308
         PUSH(8e008510-9bb1-457d-9f70-897aba865db9) PUSH(db9a1e3d-45cb-4abb-853b-e5387fdb2e2d) AND END
  UI: 'NVMEINT13'
  PE32: 4224 bytes
    machine                  0x8664  (x64)
    characteristics          0x2022  EXECUTABLE_IMAGE
    linker                   0.00
    timeDateStamp            0x55BF0F1C
    addressOfEntryPoint      0x6DC
    baseOfCode               0x2A0
    imageBase                0x180000000
    sectionAlignment         0x20
    fileAlignment            0x20
    sizeOfImage              0x1080
    sizeOfHeaders            0x2A0
    subsystem                11 (EFI_RUNTIME_DRIVER)
    dllCharacteristics       0x0000
    osVersion                0.00
    stack reserve/commit     0x0 / 0x0
    heap reserve/commit      0x0 / 0x0
    dataDirectory[export]    -
    dataDirectory[import]    -
    dataDirectory[resource]  -
    dataDirectory[exception] -
    dataDirectory[certificate] -
    dataDirectory[baseReloc] rva 0x1060 size 0x10
    dataDirectory[debug]     -
    dataDirectory[arch]      -
    dataDirectory[globalPtr] -
    dataDirectory[tls]       -
    dataDirectory[loadConfig] -
    dataDirectory[boundImport] -
    dataDirectory[iat]       -
    dataDirectory[delayImport] -
    dataDirectory[clr]       -
    dataDirectory[reserved]  -
    section .text    vsize 0x677   vaddr 0x2A0   rawsize 0x680   rawptr 0x2A0   flags 0x60000020  code
    section .rdata   vsize 0xB4    vaddr 0x920   rawsize 0xC0    rawptr 0x920   flags 0x40000040  rdata
    section .data    vsize 0x630   vaddr 0x9E0   rawsize 0x640   rawptr 0x9E0   flags 0xC0000040  data
    section          vsize 0x30    vaddr 0x1020  rawsize 0x40    rawptr 0x1020  flags 0x40000040  rdata
    section .reloc   vsize 0x10    vaddr 0x1060  rawsize 0x20    rawptr 0x1060  flags 0x42000040  rdata
  GUIDs referenced: 16-byte objects at 13 RIP-relative data addresses (code -> data)
    rva 0x09E0 code  d4e79dae-aafc-4382-9540-3e3fa42d4255                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED', '71 Nvme']
        reference at 0x70D:
             06FF: lea      rax, [rip - 0x1e6]
             0706: lea      r9, [rip + 0x8fb]
          >> 070D: lea      rdx, [rip + 0x2cc]
             0714: mov      qword ptr [rip + 0x8ed], rax
             071B: mov      rax, qword ptr [rip + 0x886]
             0722: lea      rcx, [rsp + 0x40]
             0727: xor      r8d, r8d
             072A: call     qword ptr [rax + 0x80]
             0730: add      rsp, 0x28
    rva 0x09F0 code  b2000001-0000-4200-0000-000000000000                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED']
        reference at 0x303:
             02FC: jne      0x352
             02FE: mov      rdx, qword ptr [rsp + 0x48]
          >> 0303: mov      rax, qword ptr [rip + 0x6e6]
             030A: mov      r9d, 2
             0310: movzx    ecx, word ptr [rdx + 0x1c7]
             0317: lea      r8d, [r9 + 0xe]
             031B: mov      qword ptr [rcx + rdx], rax
             031F: movzx    eax, word ptr [rip + 0x6d2]
             0326: mov      word ptr [rcx + rdx + 8], ax
    rva 0x09F8 code  00000000-0000-0000-1085-008eb19b7d45                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED']
        reference at 0x31F:
             0317: lea      r8d, [r9 + 0xe]
             031B: mov      qword ptr [rcx + rdx], rax
          >> 031F: movzx    eax, word ptr [rip + 0x6d2]
             0326: mov      word ptr [rcx + rdx + 8], ax
             032B: mov      al, byte ptr [rip + 0x6c9]
             0331: mov      byte ptr [rcx + rdx + 0xa], al
             0335: mov      rax, qword ptr [rip + 0xc54]
             033C: movzx    edx, word ptr [rsp + 0x40]
             0341: mov      rcx, qword ptr [rsp + 0x48]
    rva 0x09FA code  00000000-0000-8510-008e-b19b7d459f70                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED']
        reference at 0x32B:
             031F: movzx    eax, word ptr [rip + 0x6d2]
             0326: mov      word ptr [rcx + rdx + 8], ax
          >> 032B: mov      al, byte ptr [rip + 0x6c9]
             0331: mov      byte ptr [rcx + rdx + 0xa], al
             0335: mov      rax, qword ptr [rip + 0xc54]
             033C: movzx    edx, word ptr [rsp + 0x40]
             0341: mov      rcx, qword ptr [rsp + 0x48]
             0346: call     qword ptr [rax + 0x40]
             0349: mov      qword ptr [rip + 0xc48], rax
    rva 0x0A00 code  8e008510-9bb1-457d-9f70-897aba865db9                                             target: ['102 CSMCORE', '104 BIOSBLKIO', '12 PciBus', '141 SMBios64'] | donor: ['0 FV_MAIN_NESTED', '109 CSMCORE', '111 BIOSBLKIO', '12 PciBus']
    rva 0x0F90 code  00000000-0000-0000-0000-000000000000                                             target: ['0 Descriptor region', '0 FV_MAIN_NESTED', '0 Intel microcode', '0 IntelSaGopDriver'] | donor: ['0 Descriptor region', '0 FV_MAIN_NESTED', '0 Intel microcode', '0 IntelSaGopDriver']
  PE32 sha256: d9ace0b7310a7703095ece1eb5f596f8b74f20b461ea4b496967719813394dff
==============================================================================================================
FILE 72 NvmeSmm
  FFS: guid e5e2c9d9-5bf5-497e-8860-94f81a09ade0  type 0x07  attrs 0x40  state 0xF8  size 0x2B41  header-checksum A9 (valid: True)  data-checksum 0x8F
  header bytes: d9c9e2e5f55b7e49886094f81a09ade0a98f0740412b00f8
  top section type 0x13 size 0x28 pad 0
  top section type 0x01 size 0x2B01 pad 0
  effective section type 0x13 size 0x28 pad 0
  effective section type 0x10 size 0x2AE4 pad 0
  effective section type 0x15 size 0x14 pad 0
  DEPEX: 02b7bfccf4e0f6fd479dd410a8f150c19102dcc6a318ea5ec848a1c1b53389f989990308
         PUSH(f4ccbfb7-f6e0-47fd-9dd4-10a8f150c191) PUSH(18a3c6dc-5eea-48c8-a1c1-b53389f98999) AND END
  UI: 'NvmeSmm'
  PE32: 10976 bytes
    machine                  0x8664  (x64)
    characteristics          0x2022  EXECUTABLE_IMAGE
    linker                   0.00
    timeDateStamp            0x55BF0F1C
    addressOfEntryPoint      0xA74
    baseOfCode               0x2A0
    imageBase                0x180000000
    sectionAlignment         0x20
    fileAlignment            0x20
    sizeOfImage              0x2AE0
    sizeOfHeaders            0x2A0
    subsystem                11 (EFI_RUNTIME_DRIVER)
    dllCharacteristics       0x0000
    osVersion                0.00
    stack reserve/commit     0x0 / 0x0
    heap reserve/commit      0x0 / 0x0
    dataDirectory[export]    -
    dataDirectory[import]    -
    dataDirectory[resource]  -
    dataDirectory[exception] -
    dataDirectory[certificate] -
    dataDirectory[baseReloc] rva 0x2AA0 size 0x28
    dataDirectory[debug]     -
    dataDirectory[arch]      -
    dataDirectory[globalPtr] -
    dataDirectory[tls]       -
    dataDirectory[loadConfig] -
    dataDirectory[boundImport] -
    dataDirectory[iat]       -
    dataDirectory[delayImport] -
    dataDirectory[clr]       -
    dataDirectory[reserved]  -
    section .text    vsize 0x1D7E  vaddr 0x2A0   rawsize 0x1D80  rawptr 0x2A0   flags 0x60000020  code
    section .rdata   vsize 0x1B4   vaddr 0x2020  rawsize 0x1C0   rawptr 0x2020  flags 0x40000040  rdata
    section .data    vsize 0x7A0   vaddr 0x21E0  rawsize 0x7A0   rawptr 0x21E0  flags 0xC0000040  data
    section          vsize 0x108   vaddr 0x2980  rawsize 0x120   rawptr 0x2980  flags 0x40000040  rdata
    section .reloc   vsize 0x28    vaddr 0x2AA0  rawsize 0x40    rawptr 0x2AA0  flags 0x42000040  rdata
  GUIDs referenced: 16-byte objects at 30 RIP-relative data addresses (code -> data)
    rva 0x21E0 code  ec2bd1fd-e3b0-429b-addf-9657935a3684                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED', '71 Nvme']
        reference at 0xA58:
             0A4C: mov      rax, qword ptr [rip + 0x1f1d]
             0A53: lea      r8, [rsp + 0x28]
          >> 0A58: lea      rdx, [rip + 0x1781]
             0A5F: lea      rcx, [rip - 0x38a]
             0A66: call     qword ptr [rax + 0xe0]
             0A6C: xor      eax, eax
             0A6E: add      rsp, 0x30
             0A72: pop      rbx
             0A73: ret      
    rva 0x21F0 code  80000320-0001-0000-2003-008001000000                                             target: NOT FOUND | donor: ['0 FV_MAIN_NESTED']
        reference at 0x956:
             0950: jae      0x946
             0952: movzx    eax, byte ptr [rcx + 1]
          >> 0956: lea      rdx, [rip + 0x1893]
             095D: call     qword ptr [rdx + rax*8]
             0960: xor      eax, eax
             0962: add      rsp, 0x28
             0966: ret      
             0967: int3     
             0968: push     rbx
    rva 0x2260 code  18a3c6dc-5eea-48c8-a1c1-b53389f98999                                             target: ['119 OemActivation', '31 SmmChildDispatcher2', '32 AcpiModeEnable', '34 SBSMI'] | donor: ['0 FV_MAIN_NESTED', '115 OemActivation', '134 SmmCommunicate', '216 CRBSMI']
    rva 0x2270 code  f4ccbfb7-f6e0-47fd-9dd4-10a8f150c191                                             target: ['119 OemActivation', '135 SmmBase', '173 USBRT', '31 SmmChildDispatcher2'] | donor: ['0 FV_MAIN_NESTED', '113 NvramSmi', '115 OemActivation', '133 SmmBase']
    rva 0x2280 code  09576e91-6d3f-11d2-8e39-00a0c969723b  EFI_DEVICE_PATH_PROTOCOL                   target: ['1 IntelGopDriver', '10 Runtime', '102 CSMCORE', '104 BIOSBLKIO'] | donor: ['0 FV_MAIN_NESTED', '1 IntelGopDriver', '10 Runtime', '101 LxUndiDxe']
    rva 0x2290 code  395c33fe-287f-413e-a055-8088c0e1d43e                                             target: ['10 Runtime', '119 OemActivation', '129 OFBD', '144 SmbiosDMIEdit'] | donor: ['0 FV_MAIN_NESTED', '10 Runtime', '103 BDRSMM', '105 DualBiosSMM']
    rva 0x22A0 code  0004ff7f-0001-0000-b38f-e87cd74b7946                                             target: ['0 IntelSaGopDriver', '10 Runtime', '100 Slp10', '101 SlpSupport'] | donor: ['0 FV_MAIN_NESTED', '0 IntelSaGopDriver', '10 Runtime', '100 OnboardControllerCtrl']
    rva 0x27F0 code  d2b2b828-0826-48a7-b3df-983c006024f0  EFI_STATUS_CODE_RUNTIME_PROTOCOL           target: ['0 IntelSaGopDriver', '10 Runtime', '102 CSMCORE', '11 ReFlash'] | donor: ['0 FV_MAIN_NESTED', '0 IntelSaGopDriver', '10 Runtime', '103 BDRSMM']
    rva 0x2800 code  6afd2b77-98c1-4acd-a6f9-8a9439de0fb1                                             target: ['0 IntelSaGopDriver', '10 Runtime', '102 CSMCORE', '11 ReFlash'] | donor: ['0 FV_MAIN_NESTED', '0 IntelSaGopDriver', '10 Runtime', '103 BDRSMM']
    rva 0x2840 code  5b1b31a1-9562-11d2-8e3f-00a0c969723b  EFI_LOADED_IMAGE_PROTOCOL                  target: ['0 IntelSaGopDriver', '1 IntelGopDriver', '10 Runtime', '100 Slp10'] | donor: ['0 FV_MAIN_NESTED', '0 IntelSaGopDriver', '1 IntelGopDriver', '10 Runtime']
    rva 0x2850 code  1390954d-da95-4227-9328-7282c217daa8                                             target: ['0 IntelSaGopDriver', '10 Runtime', '107 HeciSmm', '120 AcpiPlatform'] | donor: ['0 FV_MAIN_NESTED', '0 IntelSaGopDriver', '10 Runtime', '100 OnboardControllerCtrl']
    rva 0x2860 code  00000000-0000-0000-0000-000000000000                                             target: ['0 Descriptor region', '0 FV_MAIN_NESTED', '0 Intel microcode', '0 IntelSaGopDriver'] | donor: ['0 Descriptor region', '0 FV_MAIN_NESTED', '0 Intel microcode', '0 IntelSaGopDriver']
  PE32 sha256: 2070f9c9bcd0fabd3d69e64f4d99deea2592124a9c23de383ac551a1838a8b0b

