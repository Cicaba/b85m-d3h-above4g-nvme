"""Apply the one-byte NBPEI patch directly in the uncompressed PEI firmware volume.

usage: finalize_nbpei.py <in_image> <out_image>

UEFIReplace/UEFIPatch 0.28 corrupt the pad files of the PEI volume (LongSoft/UEFITool issue
#231), which moves an alignment-critical file and stops the board from booting. The NBPEI
change is a single byte (CPU HOB SizeOfMemorySpace 36 -> 39 bits) inside a PE32 section
that is stored uncompressed, so it is patched in place and the FFS data checksum is fixed.
Nothing else in the PEI volume is touched.
"""
import struct
import sys

# Offsets in the stock B85MD3H.F15 image (GA-B85M-D3H rev 1.0/1.1/1.2)
NBPEI_FILE = 0x7D5E20            # FFS file 79AA6086-035A-4AD9-A89A-A6D5AA27F0E2
NBPEI_FILE_SIZE = 0x4598
NBPEI_PE32_BODY = 0x7D5E88       # PE32 section body inside that file
PATCH_OFF_IN_PE = 0x1D87         # the immediate of `mov byte ptr [eax+8], 0x24`
PEI_FV = (0x730000, 0x800000)


def ffs_data_checksum_ok(img):
    """FFS_ATTRIB_CHECKSUM set: sum of all file data bytes plus the checksum byte is 0 mod 256."""
    start, end = NBPEI_FILE + 0x18, NBPEI_FILE + NBPEI_FILE_SIZE
    return (sum(img[start:end]) + img[NBPEI_FILE + 0x11]) & 0xFF == 0


def ffs_header_checksum_ok(img):
    """Header checksum: sum of the header bytes (excluding State and the two checksum bytes) plus
    the header checksum byte is 0 mod 256."""
    hdr = img[NBPEI_FILE:NBPEI_FILE + 0x18]
    return (sum(hdr) - hdr[0x10] - hdr[0x11] - hdr[0x17] + hdr[0x10]) & 0xFF == 0


def main():
    src, dst = sys.argv[1], sys.argv[2]
    img = bytearray(open(src, "rb").read())
    assert len(img) == 0x800000, "not an 8 MB full SPI image"
    assert img[0x7D5E20:0x7D5E30] == bytes.fromhex("8660AA795A03D94AA89AA6D5AA27F0E2"), "NBPEI GUID not found at the expected offset"
    assert img[NBPEI_FILE + 0x10:NBPEI_FILE + 0x18] == bytes.fromhex("F4E40640984500F8"), "unexpected NBPEI FFS header fields"
    assert img[NBPEI_PE32_BODY - 4:NBPEI_PE32_BODY] == bytes.fromhex("24450010"), "PE32 section header not where expected"
    assert img[NBPEI_FILE + 0x12] == 0x06 and img[NBPEI_FILE + 0x13] == 0x40, "unexpected FFS type/attributes"
    assert img[NBPEI_FILE + 0x17] & 0x07 == (0xF8 & 0x07), "unexpected FFS state"
    assert struct.unpack_from("<I", img, NBPEI_PE32_BODY + 0x3C)[0] == 0xB8 and img[NBPEI_PE32_BODY:NBPEI_PE32_BODY + 2] == b"MZ", "PE32 body not where expected"
    patch_site = bytes.fromhex("8B45FCC64008248B45FCC6400910")
    assert img[NBPEI_PE32_BODY + 0x1D81:NBPEI_PE32_BODY + 0x1D81 + len(patch_site)] == patch_site, "original instruction bytes differ"
    assert ffs_header_checksum_ok(img), "FFS header checksum mismatch in the source image"
    assert ffs_data_checksum_ok(img), "FFS data checksum mismatch in the source image"
    old_cs = img[NBPEI_FILE + 0x11]

    img[NBPEI_PE32_BODY + PATCH_OFF_IN_PE] = 0x27          # was 0x24 (36 bits) -> 39 bits
    img[NBPEI_FILE + 0x11] = (img[NBPEI_FILE + 0x11] - (0x27 - 0x24)) & 0xFF

    assert ffs_data_checksum_ok(img), "FFS data checksum does not verify after the patch"
    with open(dst, "wb") as fh:
        fh.write(img)
    source = bytearray(open(src, "rb").read())
    diff = [i for i in range(*PEI_FV) if img[i] != source[i]]
    print(f"NBPEI patched in place: PE32 byte 0x{NBPEI_PE32_BODY + PATCH_OFF_IN_PE:X} 0x24 -> 0x27, "
          f"FFS data checksum 0x{old_cs:02X} -> 0x{img[NBPEI_FILE + 0x11]:02X}; PEI volume bytes changed: {[hex(i) for i in diff]}")


if __name__ == "__main__":
    main()
