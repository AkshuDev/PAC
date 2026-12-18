#pragma once

#include <stdint.h>
#include <stddef.h>

#include <elf.h>

#include <pac-asm.h>

#define _LINKER_PAGE_SIZE 0x1000

typedef struct {
    char* name;
    Elf64_Shdr sh;
    uint8_t* data;

    size_t loaded_vaddr;
    size_t loaded_off;
} InSection;

typedef struct {
    uint8_t* buffer;
    size_t size;
    size_t capacity;
    size_t out_offset; // final offset in output ELF
    size_t out_vaddr; // final virtual addr
    size_t max_align;
	size_t memalign; // vaddr Memory Alignment
    size_t padded_size;
    char* name;

    size_t sh_name_off;
    size_t sh_type;
    size_t sh_flags;
	size_t sh_info;
} OutSection;

typedef struct {
	Elf64_Rela* rela;
	Elf64_Shdr* sec;
	InSection* isec;
	size_t rela_count;
} InRelocation;

typedef struct {
	SymbolVisibility vis;
	InSection* section;

	Elf64_Sym sym;
} ObjectSymbol;

typedef struct {
	const char* name;
	Elf64_Sym sym;
} SharedSymbol;

typedef struct {
    InSection* sections;
    size_t section_count;

    ObjectSymbol* symbols;
    size_t symbol_count;
	size_t external_symbol_count;

	InRelocation relas[20];
    size_t rela_count;

    const char* strtab;
    const char* shstrtab;
    const char* data;
	const char* name;

	size_t data_len;
} ObjectFile;

typedef struct {
    SharedSymbol* symbols;
    size_t symbol_count;

    const char* dynstr;
    const char* data;
	const char* name;

	size_t data_len;
} SharedLibrary;

typedef struct {
    SharedSymbol* symbol;

	IRInstruction instructions[16]; // 16 Instructions MAX
	size_t instruction_count;

    size_t plt_idx;
    size_t got_idx;
} PLTEntry;

typedef struct {
    char** names;
    size_t count;
} SectionOrder;

const char* _linker_read_file(const char* path, size_t* len);

bool _linker_create_ofiles(char** input_files, size_t input_file_count, ObjectFile** objfiles, size_t* objfile_count, size_t* machine, size_t* class, SectionOrder* order);
void _linker_free_objfile(ObjectFile* objfiles, size_t objfile_count);
void _linker_resolve_relocs(InRelocation* irel, ObjectFile* ofile, size_t j);
bool _linker_verify_raw_ofile(const char* name, const char* data, size_t size, bool print_error);
bool _linker_resolve_extern_symbols(ObjectFile* objfiles, size_t objfile_count);
bool _linker_precompute_addresses(SectionOrder* order, OutSection* outsecs, ObjectFile* objfiles, size_t objfile_count, size_t* vaddr, size_t* file_off, bool const_outsec_alignment);
void _linker_fix_outsections_addresses_n_offsets(SectionOrder* order, OutSection* outsecs, ObjectFile* objfiles, size_t objfile_count, size_t* vaddr, size_t* file_off);
void _linker_merge_outsections(SectionOrder* order, OutSection* outsecs, ObjectFile* objfiles, size_t objfile_count);

bool _linker_pac_link_elf64(char* entry, char* outfile, char** input_files, size_t input_file_count, LinkerArgs args);
bool _linker_pac_link_elf32(char* entry, char* outfile, char** input_files, size_t input_file_count, LinkerArgs args);
bool _linker_pac_link_pe64(char* entry, char* outfile, char** input_files, size_t input_file_count, LinkerArgs args);