#include "loader/elf/elf.hpp"

#include <cassert>
#include <cstdint>
#include <iostream>

static void test_elf32_relocation_types() {
  // Little-endian ELF32 with null, string, symbol, data and relocation sections.
  constexpr std::uint32_t shoff = 52, shsize = 40;
  constexpr auto strings = shoff + 5 * shsize;
  constexpr auto symbols = strings + 4;
  constexpr auto data = symbols + 3 * 16;
  constexpr auto relocs = data + 8;
  for (bool rela : {false, true}) {
    const auto stride = rela ? 12u : 8u;
    std::vector<std::uint8_t> bytes{0x7f, 'E', 'L', 'F', 1, 1, 1};
    bytes.resize(relocs + 2 * stride);
    auto put32 = [&](std::size_t offset, std::uint32_t value) {
      for (unsigned i = 0; i < 4; ++i)
        bytes[offset + i] = static_cast<std::uint8_t>(value >> (8 * i));
    };
    bytes[16] = 1; // ET_REL
    bytes[18] = 3; // EM_386
    put32(20, 1);  // EV_CURRENT
    put32(32, shoff);
    bytes[40] = 52;
    bytes[46] = shsize;
    bytes[48] = 5;

    auto section = [&](unsigned index, unsigned type, unsigned offset,
                       unsigned size, unsigned link, unsigned info,
                       unsigned entry_size) {
      const auto base = shoff + index * shsize;
      put32(base + 4, type);
      put32(base + 16, offset);
      put32(base + 20, size);
      put32(base + 24, link);
      put32(base + 28, info);
      put32(base + 32, 4);
      put32(base + 36, entry_size);
    };
    section(1, 3, strings, 4, 0, 0, 0); // SHT_STRTAB
    section(2, 2, symbols, 48, 1, 3, 16); // SHT_SYMTAB
    section(3, 1, data, 8, 0, 0, 0); // SHT_PROGBITS
    section(4, rela ? 4 : 9, relocs, 2 * stride, 2, 3, stride);

    bytes[strings + 1] = 'x';
    put32(symbols + 32, 1); // symbol 2 names the string at offset 1
    bytes[symbols + 32 + 14] = 3; // st_shndx: data section
    put32(relocs + 4, 0x22a); // symbol 2, R_386_IRELATIVE (42)
    put32(relocs + stride, 4);
    put32(relocs + stride + 4, 0x101); // symbol 1, R_386_32 (1)
    if (rela)
      put32(relocs + 8, 7);

    const auto file = caraxes::elf::parse(bytes);
    assert(file.relocations.size() == 2);
    assert(file.relocations[0].type == 42);
    assert(file.relocations[0].symbol_index == 2);
    assert(file.relocations[0].symbol_name == "x");
    assert(file.relocations[0].addend == (rela ? 7 : 0));
    assert(file.relocations[1].type == 1);
    assert(file.relocations[1].symbol_index == 1);
  }
}

int main(int argc, char **argv) {
  test_elf32_relocation_types();
  const auto file = caraxes::elf::parse_file(argc > 1 ? argv[1] : "../hello");
  assert(file.header.elf_class == caraxes::elf::Class::Elf64);
  assert(file.header.endian == caraxes::elf::Endian::Little);
  assert(file.header.machine == 62);
  assert(file.header.entry != 0);
  assert(!file.program_headers.empty());
  assert(!file.sections.empty());
  assert(file.section(".text") != nullptr);
  assert(file.section(".shstrtab") != nullptr);
  assert(file.section(".text")->size > 0);
  assert(!file.relocations.empty());

  const auto *bss = file.section(".bss");
  assert(bss != nullptr);
  assert(file.section_bytes(*bss).size() == bss->size);

  auto write16 = [](std::vector<std::uint8_t> &bytes, std::size_t offset,
                    std::uint16_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value);
    bytes[offset + 1] = static_cast<std::uint8_t>(value >> 8);
  };
  auto write64 = [](std::vector<std::uint8_t> &bytes, std::size_t offset,
                    std::uint64_t value) {
    for (std::size_t i = 0; i < 8; ++i)
      bytes[offset + i] = static_cast<std::uint8_t>(value >> (i * 8));
  };
  auto extended_sections = file.bytes;
  write16(extended_sections, 60, 0); // e_shnum = SHN_XNUM
  write64(extended_sections, static_cast<std::size_t>(file.header.section_header_offset) +
                                32,
          file.sections.size());
  const auto extended = caraxes::elf::parse(extended_sections);
  assert(extended.sections.size() == file.sections.size());
  assert(extended.header.section_header_count_full == file.sections.size());

  auto extended_programs = file.bytes;
  write16(extended_programs, 56, 0xffff); // e_phnum = PN_XNUM
  write16(extended_programs, static_cast<std::size_t>(file.header.section_header_offset) +
                               44,
          static_cast<std::uint16_t>(file.program_headers.size()));
  const auto extended_phdrs = caraxes::elf::parse(extended_programs);
  assert(extended_phdrs.program_headers.size() == file.program_headers.size());

  bool rejected = false;
  try {
    caraxes::elf::parse(std::vector<std::uint8_t>{0x7f, 'E', 'L', 'F', 2, 1});
  } catch (const caraxes::elf::Error &) {
    rejected = true;
  }
  assert(rejected);
  std::cout << "ELF loader tests passed\n";
}
