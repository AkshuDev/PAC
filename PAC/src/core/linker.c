#include <stdlib.h>
#include <stdio.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

#include <elf.h>
#include <pecoff.h>

#include <sys/stat.h>

#include <pac.h>
#include <pac-linker.h>
#include <pac-asm.h>
#include <pac-extra.h>
#include <pac-pvcpu-encoder.h>

#define PAGE_SIZE 0x1000

typedef struct {
	Elf64_Word nbucket;
	Elf64_Word nchain;
} Elf64_SysV_HashHdr;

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

    char* strtab;
    char* shstrtab;
    char* data;
	char* name;

	size_t data_len;
} ObjectFile;

typedef struct {
    SharedSymbol* symbols;
    size_t symbol_count;

    char* dynstr;

    char* data;
	char* name;

	size_t data_len;
} SharedLibrary;

typedef struct {
    char** names;
    size_t count;
} SectionOrder;

static char* linker_read_file(const char* path, size_t* len) {
	if (!path || !len) return NULL;

    FILE* f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, COLOR_RED "Linker Error: Cannot open file '%s'\n" COLOR_RESET, path);
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    size_t size = ftell(f);
    rewind(f);

    char* buffer = malloc(size + 1);
	if (!buffer) {
		fclose(f);
		return NULL;
	}

    fread(buffer, 1, size, f);
    buffer[size] = '\0';
    fclose(f);
    *len = size;
    return buffer;
}

const char* linker_format_to_str(LinkerFormat outformat) {
    switch (outformat) {
        case ELF64: return "elf64";
        case ELF32: return "elf32";
        case WIN32: return "win32";
        case WIN64: return "win64";
        case BINARY: return "binary";
        default: return "Unknown";
    }
    return NULL;
}

LinkerFormat str_to_linker_format(char* s) {
    if (!s) return (LinkerFormat)-1;

    if (strcmp(s, "elf64") == 0) return ELF64;
    else if (strcmp(s, "elf32") == 0) return ELF32;
    else if (strcmp(s, "win64") == 0) return WIN64;
    else if (strcmp(s, "win32") == 0) return WIN32;
    else if (strcmp(s, "binary") == 0) return BINARY;

    return (LinkerFormat)-1;
}

static void free_objfile(ObjectFile* objfiles, size_t objfile_count) {
    if (objfile_count < 1 || !objfiles) return;

    for (size_t i = 0; i < objfile_count; i++) {
        ObjectFile* objfile = &objfiles[i];
        if (objfile->data) free(objfile->data);

        if (objfile->section_count < 1) continue;
        if (objfile->sections) free(objfile->sections);
		if (objfile->symbols) free(objfile->symbols);
    }
    free(objfiles);
}

static void resolve_relocs(InRelocation* irel, ObjectFile* ofile, size_t j) {
	if (!irel || !ofile) return;

	for (size_t k = 0; k < irel->rela_count; k++) {
		Elf64_Rela* reloc = &irel->rela[k];
		
		if (irel->sec->sh_info > ofile->section_count) {
			printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' needs relocation written to an unknown section, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
			continue;
		} 

		InSection* isec = &ofile->sections[irel->sec->sh_info];
		if (reloc->r_offset > isec->sh.sh_size) {
			printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' is outside section, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
			continue;
		}

		size_t rsym = ELF64_R_SYM(reloc->r_info);
		size_t rtype = ELF64_R_TYPE(reloc->r_info);

		if (rsym + 1 > ofile->symbol_count) {
			printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' requires unknown symbol, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
			continue;
		}

		ObjectSymbol* osym = &ofile->symbols[rsym];
		Elf64_Sym* sym = &osym->sym;

		if (ELF64_ST_TYPE(sym->st_info) != STT_OBJECT && ELF64_ST_TYPE(sym->st_info) != STT_FUNC) {
			printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' uses symbol whose type is neither Func or Object, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
			continue;
		} else if (!osym->section) {
			printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' uses symbol which is placed in an unknown section, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
			continue;
		}

		InSection* sec = osym->section;
		int64_t addr = sym->st_value + sec->loaded_vaddr + reloc->r_addend;
		size_t off = reloc->r_offset + isec->sh.sh_offset;
		switch (rtype) {
			case R_PVCPU_8:
			case R_X86_64_8: {
				if (off + sizeof(uint8_t) > ofile->data_len) {
					printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' is outside file, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
					continue;
				} else if (addr > 0x7F) {
					printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' cannot be fulfilled since ADDR cannot fit, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
					continue;
				}
				*(uint8_t*)(&ofile->data[off]) = (uint8_t)addr;
				break;
			}
			case R_PVCPU_16:
			case R_X86_64_16: {
				if (off + sizeof(uint16_t) > ofile->data_len) {
					printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' is outside file, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
					continue;
				} else if (addr > 0x7FFF) {
					printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' cannot be fulfilled since ADDR cannot fit, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
					continue;
				}
				memcpy(&ofile->data[off], &addr, sizeof(uint16_t));
				break;
			}
			case R_PVCPU_32:
			case R_X86_64_32: {
				if (off + sizeof(uint32_t) > ofile->data_len) {
					printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' is outside file, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
					continue;
				} else if (addr > 0x7FFFFFFF) {
					printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' cannot be fulfilled since ADDR cannot fit, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
					continue;
				}
				memcpy(&ofile->data[off], &addr, sizeof(uint32_t));
				break;
			}
			case R_PVCPU_64:
			case R_X86_64_64: {
				if (off + sizeof(uint64_t) > ofile->data_len) {
					printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' is outside file, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
					continue;
				} else if (addr > 0x7FFFFFFFFFFFFFFF) {
					printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' cannot be fulfilled since ADDR cannot fit, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
					continue;
				}
				memcpy(&ofile->data[off], &addr, sizeof(uint64_t));
				break;
			}
			case R_PVCPU_PC_8:
			case R_X86_64_PC8: {
				addr = addr - (isec->loaded_vaddr + reloc->r_offset);
				if (off + sizeof(uint8_t) > ofile->data_len) {
					printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' is outside file, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
					continue;
				} else if (addr > 0x7F) {
					printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' cannot be fulfilled since ADDR cannot fit, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
					continue;
				}
				*(uint8_t*)(&ofile->data[off]) = (uint8_t)addr;
				break;
			}
			case R_PVCPU_PC_16:
			case R_X86_64_PC16: {
				addr = addr - (isec->loaded_vaddr + reloc->r_offset);
				if (off + sizeof(uint16_t) > ofile->data_len) {
					printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' is outside file, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
					continue;
				} else if (addr > 0x7FFF) {
					printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' cannot be fulfilled since ADDR cannot fit, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
					continue;
				}
				memcpy(&ofile->data[off], &addr, sizeof(uint16_t));
				break;
			}
			case R_PVCPU_PC_32:
			case R_X86_64_PC32: {
				addr = addr - (isec->loaded_vaddr + reloc->r_offset);
				if (off + sizeof(uint32_t) > ofile->data_len) {
					printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' is outside file, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
					continue;
				} else if (addr > 0x7FFFFFFF) {
					printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' cannot be fulfilled since ADDR cannot fit, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
					continue;
				}
				memcpy(&ofile->data[off], &addr, sizeof(uint32_t));
				break;
			}
			case R_PVCPU_PC_64:
			case R_X86_64_PC64: {
				addr = addr - (isec->loaded_vaddr + reloc->r_offset);
				if (off + sizeof(uint64_t) > ofile->data_len) {
					printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' is outside file, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
					continue;
				} else if (addr > 0x7FFFFFFFFFFFFFFF) {
					printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' cannot be fulfilled since ADDR cannot fit, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
					continue;
				}
				memcpy(&ofile->data[off], &addr, sizeof(uint64_t));
				break;
			}
			default: {
				printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' has invalid/unsupported type, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
				continue;
			}
		}
	}
}

static bool verify_raw_ofile(const char* name, char* data, size_t size, bool print_error) {
	if (!data) return false;
	if (size < sizeof(Elf64_Ehdr)) return false;

	Elf64_Ehdr* ehdr = (Elf64_Ehdr*)data;
	if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: File '%s' doesn't contain valid ELF Magic!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF File '%s' is not a ELF64 file!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_ident[EI_DATA] != ELFDATA2LSB) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 File '%s' doesn't use Little-Endian!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_ident[EI_VERSION] != EV_CURRENT) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 File '%s' doesn't use supported ELF version!\n" COLOR_RESET, name);
		return false;
	}

	if (ehdr->e_ehsize != sizeof(Elf64_Ehdr)) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 File '%s' has invalid header size!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_type != ET_REL) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 File '%s' isnt a object file!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_machine == EM_NONE) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Object File '%s' specifies an unknown machine!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_version != EV_CURRENT) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Object File '%s' doesn't use supported ELF version!\n" COLOR_RESET, name);
		return false;
	}

	if (ehdr->e_phnum != 0) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Object File '%s' contains program headers!\n" COLOR_RESET, name);
		return false;
	}

	if (ehdr->e_shnum == 0) {
		if (print_error) fprintf(stderr, COLOR_YELLOW "Linker Warning: ELF64 Object File '%s' contains no sections!\n" COLOR_RESET, name);
		goto skip_section_verification;
	}

	if (ehdr->e_shentsize != sizeof(Elf64_Shdr)) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Object File '%s' specifies invalid Section Header size!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_shoff >= size) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Object File '%s' contains invalid Section Header offset!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_shnum > (UINT64_MAX - ehdr->e_shoff) / sizeof(Elf64_Shdr)) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Object File '%s' contains invalid section count!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_shnum > (size - ehdr->e_shoff) / sizeof(Elf64_Shdr)) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Object File '%s' contains invalid section offset!\n" COLOR_RESET, name);
		return false;
	}

	if (ehdr->e_shstrndx != SHN_UNDEF && ehdr->e_shstrndx >= ehdr->e_shnum) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Object File '%s' contains invalid shstr section index!\n" COLOR_RESET, name);
		return false;
	}

	size_t sh_start = ehdr->e_shoff;
	size_t sh_end = sh_start + (ehdr->e_shnum*sizeof(Elf64_Shdr));

	for (Elf64_Half i = 0; i < ehdr->e_shnum; i++) {
		Elf64_Shdr sh;
		memcpy(&sh, ((uint8_t*)data + ehdr->e_shoff) + (i*sizeof(Elf64_Shdr)), sizeof(sh));

		if (sh.sh_type != SHT_NOBITS && sh.sh_type != SHT_NULL) {
			if (sh.sh_offset > size || sh.sh_offset < sizeof(Elf64_Ehdr) || (sh.sh_offset > sh_start && sh.sh_offset < sh_end)) {
				if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Object File '%s' contains invalid data offset! (in section %d)\n" COLOR_RESET, name, i);
				return false;
			}

			if (sh.sh_size > UINT64_MAX - sh.sh_offset) {
				if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Object File '%s' contains invalid data size! (in section %d)\n" COLOR_RESET, name, i);
				return false;
			}
			if (sh.sh_size + sh.sh_offset > size) {
				if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Object File '%s' contains invalid data offset or size! (in section %d)\n" COLOR_RESET, name, i);
				return false;
			}

			if (sh.sh_link >= ehdr->e_shnum) {
				if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Object File '%s' contains invalid section link! (in section %d)\n" COLOR_RESET, name, i);
				return false;
			}

			if (sh.sh_addralign > 1 && (sh.sh_addralign & (sh.sh_addralign - 1)) != 0) {
				if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Object File '%s' contains invalid alignment! (in section %d)\n" COLOR_RESET, name, i);
				return false;
			}

			switch (sh.sh_type) {
				case SHT_SYMTAB: {
					if (sh.sh_entsize != sizeof(Elf64_Sym)) {
						if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Object File '%s' contains invalid entry size! (in section %d)\n" COLOR_RESET, name, i);
						return false;
					}

					break;
				}
				case SHT_REL: {
					if (sh.sh_entsize != sizeof(Elf64_Rel)) {
						if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Object File '%s' contains invalid entry size! (in section %d)\n" COLOR_RESET, name, i);
						return false;
					}

					break;
				}
				case SHT_RELA: {
					if (sh.sh_entsize != sizeof(Elf64_Rela)) {
						if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Object File '%s' contains invalid entry size! (in section %d)\n" COLOR_RESET, name, i);
						return false;
					}

					break;
				}
				case SHT_RELR: {
					if (sh.sh_entsize != sizeof(Elf64_Relr)) {
						if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Object File '%s' contains invalid entry size! (in section %d)\n" COLOR_RESET, name, i);
						return false;
					}

					break;
				}

				default: break;
			}
		}
	}

	skip_section_verification: {}
	return true;
}

static bool verify_shared_library_elf64(const char* name, char* data, size_t size, bool print_error) {
	if (!data) return false;
	if (size < sizeof(Elf64_Ehdr)) return false;

	Elf64_Ehdr* ehdr = (Elf64_Ehdr*)data;
	if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: File '%s' doesn't contain valid ELF Magic!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF File '%s' is not a ELF64 file!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_ident[EI_DATA] != ELFDATA2LSB) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 File '%s' doesn't use Little-Endian!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_ident[EI_VERSION] != EV_CURRENT) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 File '%s' doesn't use supported ELF version!\n" COLOR_RESET, name);
		return false;
	}

	if (ehdr->e_ehsize != sizeof(Elf64_Ehdr)) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 File '%s' has invalid header size!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_type != ET_DYN) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 File '%s' isnt a shared library!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_machine == EM_NONE) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' specifies an unknown machine!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_version != EV_CURRENT) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' doesn't use supported ELF version!\n" COLOR_RESET, name);
		return false;
	}

	if (ehdr->e_phnum == PN_XNUM){
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' uses unsupported Extended Program Header numbering!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_phnum == 0) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' doesn't contain any program headers!\n" COLOR_RESET, name);
		return false;
	}

	if (ehdr->e_phentsize != sizeof(Elf64_Phdr)) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' specifies invalid Program Header size!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_phoff >= size) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid Program Header offset!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_phnum > (UINT64_MAX - ehdr->e_phoff) / sizeof(Elf64_Phdr)) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid program header count!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_phnum > (size - ehdr->e_phoff) / sizeof(Elf64_Phdr)) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid program header offset!\n" COLOR_RESET, name);
		return false;
	}

	Elf64_Phdr phdr_dynamic = {0};
	size_t phdr_load_count = 0;
	size_t phdr_dyn_count = 0;

	for (Elf64_Half i = 0; i < ehdr->e_phnum; i++) {
		Elf64_Phdr p;
		memcpy(&p, ((uint8_t*)data + ehdr->e_phoff) + (i*sizeof(Elf64_Phdr)), sizeof(p));

		if (p.p_type != PT_NULL) {
			if (p.p_filesz > UINT64_MAX - p.p_offset) {
				if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid data size! (in program header %d)\n" COLOR_RESET, name, i);
				return false;
			}
			if (p.p_filesz + p.p_offset > size) {
				if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid data offset or size! (in program header %d)\n" COLOR_RESET, name, i);
				return false;
			}

			if (p.p_memsz > UINT64_MAX - p.p_vaddr) {
				if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains overflowing memory size! (in program header %d)\n" COLOR_RESET, name, i);
				return false;
			}
			if (p.p_filesz > p.p_memsz) {
				if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid file/memory! (in program header %d)\n" COLOR_RESET, name, i);
				return false;
			}

			if (p.p_align > 1) {
				if ((p.p_vaddr % p.p_align != p.p_offset % p.p_align)) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid alignment usage! (in program header %d)\n" COLOR_RESET, name, i);
					return false;
				}
				if ((p.p_align & (p.p_align - 1)) != 0) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid alignment! (in program header %d)\n" COLOR_RESET, name, i);
					return false;
				}
			}

			switch (p.p_type) {
				case PT_LOAD: phdr_load_count++; break;
				case PT_PHDR: {
					if (p.p_offset != ehdr->e_phoff || p.p_filesz < ehdr->e_phnum * sizeof(Elf64_Phdr)) {
						if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid PT_PHDR! (in program header %d)\n" COLOR_RESET, name, i);
						return false;
					}
					
					break;
				}
				case PT_DYNAMIC: {
					phdr_dyn_count++;
					if (phdr_dyn_count > 1) {
						if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains multiple PT_DYNAMIC headers! (in program header %d)\n" COLOR_RESET, name, i);
						return false;
					}

					if (p.p_filesz % sizeof(Elf64_Dyn) != 0) {
						if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid PT_DYNAMIC headers! (in program header %d)\n" COLOR_RESET, name, i);
						return false;
					}

					phdr_dynamic = p;
					break;
				}

				default: break;
			}
		}
	}

	if (phdr_load_count < 1) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains no PT_LOAD headers!\n" COLOR_RESET, name);
		return false;
	}
	if (phdr_dyn_count < 1) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains no PT_DYNAMIC header!\n" COLOR_RESET, name);
		return false;
	}

	Elf64_Phdr phdr_dynamic_load = {0};
	bool phdr_dynamic_in_load = false;
    for (Elf64_Half i = 0; i < ehdr->e_phnum; i++) {
        Elf64_Phdr p;
        memcpy(&p, (data+ehdr->e_phoff) + (i*sizeof(Elf64_Phdr)), sizeof(p));
        if (p.p_type != PT_LOAD) continue;

        bool data_contained_in_load = (
			(phdr_dynamic.p_offset >= p.p_offset) &&
			(phdr_dynamic.p_filesz <= p.p_filesz) &&
			(phdr_dynamic.p_offset - p.p_offset <= p.p_filesz - phdr_dynamic.p_filesz)
		);
        bool memory_contained_in_load = (
            (phdr_dynamic.p_vaddr >= p.p_vaddr) &&
            (phdr_dynamic.p_memsz <= p.p_memsz) &&
            (phdr_dynamic.p_vaddr - p.p_vaddr <= p.p_memsz - phdr_dynamic.p_memsz)
		);

        bool mapping_match = (phdr_dynamic.p_offset - p.p_offset) == (phdr_dynamic.p_vaddr - p.p_vaddr);
        if (data_contained_in_load && memory_contained_in_load && mapping_match) {
            phdr_dynamic_in_load = true;
			phdr_dynamic_load = p;
            break;
        }
    }

	if (!phdr_dynamic_in_load) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains PT_DYNAMIC outside of its respective PT_LOAD header\n" COLOR_RESET, name);
		return false;
	}

	size_t dyn_strsz = 0;
	size_t dyn_symsz = 0;

	bool found_dyn_syment = false;
	bool found_dyn_hash = false;
	bool found_dyn_symtab = false;
	bool found_dyn_strtab = false;

	for (Elf64_Xword i = 0; i < phdr_dynamic.p_filesz/sizeof(Elf64_Dyn); i++) {
		Elf64_Dyn d;
		memcpy(&d, (uint8_t*)data + phdr_dynamic.p_offset + (i*sizeof(Elf64_Dyn)), sizeof(d));

		switch (d.d_tag) {
			case DT_SYMENT: {
				if (d.d_un.d_val != sizeof(Elf64_Sym)) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid DT_SYMENT Dynamic Entry! (entry index: %u)\n" COLOR_RESET, name, i);
					return false;
				}
				found_dyn_syment = true;
				break;
			}

			case DT_STRSZ: {
				if (d.d_un.d_val < 1) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid DT_STRSZ Dynamic Entry! (entry index: %u)\n" COLOR_RESET, name, i);
					return false;
				}
				dyn_strsz = (size_t)d.d_un.d_val;
				break;
			}

			case DT_HASH: {
				if (d.d_un.d_ptr < phdr_dynamic_load.p_vaddr) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid DT_HASH Dynamic Entry! (entry index: %u)\n" COLOR_RESET, name, i);
					return false;
				}
				if (d.d_un.d_ptr - phdr_dynamic_load.p_vaddr > phdr_dynamic_load.p_filesz) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains out-of-bounds DT_HASH Dynamic Entry! (entry index: %u)\n" COLOR_RESET, name, i);
					return false;
				}
				if (sizeof(Elf64_SysV_HashHdr) + (d.d_un.d_ptr - phdr_dynamic_load.p_vaddr) > phdr_dynamic_load.p_filesz) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains out-of-bounds DT_HASH Dynamic Entry! (entry index: %u)\n" COLOR_RESET, name, i);
					return false;
				}

				uint64_t hoff = (phdr_dynamic_load.p_offset + (d.d_un.d_ptr - phdr_dynamic_load.p_vaddr));
				Elf64_SysV_HashHdr hhdr;
				memcpy(&hhdr, (uint8_t*)data + hoff, sizeof(hhdr));

				if (((uint64_t)hhdr.nbucket + hhdr.nchain) > (SIZE_MAX - sizeof(hhdr)) / sizeof(Elf64_Word)) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid DT_HASH Dynamic Entry! (entry index: %u)\n" COLOR_RESET, name, i);
					return false;
				}
				if ((sizeof(Elf64_SysV_HashHdr)+(sizeof(Elf64_Word)*((uint64_t)hhdr.nbucket+hhdr.nchain))) + (d.d_un.d_ptr - phdr_dynamic_load.p_vaddr) > phdr_dynamic_load.p_filesz) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains out-of-bounds DT_HASH Dynamic Entry! (entry index: %u)\n" COLOR_RESET, name, i);
					return false;
				}

				Elf64_Word* buckets = (Elf64_Word*)((uint8_t*)data + hoff + sizeof(hhdr));
				Elf64_Word* chains = (Elf64_Word*)((uint8_t*)data + hoff + sizeof(hhdr) + (sizeof(Elf64_Word)*hhdr.nbucket));

				for (uint32_t i = 0; i < hhdr.nbucket; i++) {
					uint32_t steps = 0;
					uint32_t sym = buckets[i];

					if (sym >= hhdr.nchain && sym != 0) {
						if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid DT_HASH Dynamic Entry! (entry index: %u)\n" COLOR_RESET, name, i);
						return false;
					}

					while (sym != STN_UNDEF) {
						if (sym >= hhdr.nchain) {
							if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid DT_HASH Dynamic Entry! (entry index: %u)\n" COLOR_RESET, name, i);
							return false;
						}
						if (++steps > hhdr.nchain) {
							if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid DT_HASH Dynamic Entry! (entry index: %u)\n" COLOR_RESET, name, i);
							return false;
						}

						sym = chains[sym];
					}
				}

				for (uint32_t i = 0; i < hhdr.nchain; i++) {
					if (chains[i] >= hhdr.nchain && chains[i] != 0) {
						if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid DT_HASH Dynamic Entry! (entry index: %u)\n" COLOR_RESET, name, i);
						return false;
					}
				}

				found_dyn_hash = true;
				dyn_symsz = sizeof(Elf64_Sym)*hhdr.nchain;
				break;
			}
		
			default: break;
		}
	}
	if (!found_dyn_syment || !found_dyn_hash || dyn_strsz < 1 || dyn_symsz < 1) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' either doesn't contain required Dynamic Entries or doesn't contain any symbols!\n" COLOR_RESET, name);
		return false;
	}

	for (Elf64_Xword i = 0; i < phdr_dynamic.p_filesz/sizeof(Elf64_Dyn); i++) {
		Elf64_Dyn d;
		memcpy(&d, (uint8_t*)data + phdr_dynamic.p_offset + (i*sizeof(Elf64_Dyn)), sizeof(d));

		switch (d.d_tag) {
			case DT_SYMTAB: {
				if (d.d_un.d_ptr < phdr_dynamic_load.p_vaddr) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid DT_SYMTAB Dynamic Entry! (entry index: %u)\n" COLOR_RESET, name, i);
					return false;
				}
				if (dyn_symsz + (d.d_un.d_ptr - phdr_dynamic_load.p_vaddr) > phdr_dynamic_load.p_filesz) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains out-of-bounds DT_SYMTAB Dynamic Entry! (entry index: %u)\n" COLOR_RESET, name, i);
					return false;
				}
				found_dyn_symtab = true;
				break;
			}

			case DT_STRTAB: {
				if (d.d_un.d_ptr < phdr_dynamic_load.p_vaddr) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid DT_STRTAB Dynamic Entry! (entry index: %u)\n" COLOR_RESET, name, i);
					return false;
				}
				if (dyn_strsz + (d.d_un.d_ptr - phdr_dynamic_load.p_vaddr) > phdr_dynamic_load.p_filesz) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains out-of-bounds DT_STRTAB Dynamic Entry! (entry index: %u)\n" COLOR_RESET, name, i);
					return false;
				}
				found_dyn_strtab = true;
				break;
			}

			default: break;
		}
	}
	if (!found_dyn_symtab || !found_dyn_strtab) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' doesn't contain required Dynamic Entries!\n" COLOR_RESET, name);
		return false;
	}

	return true;
}

__attribute__((unused))
static bool verify_shared_library_elf32(const char* name, char* data, size_t size, bool print_error) {
	if (!data) return false;
	if (size < sizeof(Elf32_Ehdr)) return false;

	Elf32_Ehdr* ehdr = (Elf32_Ehdr*)data;
	if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: File '%s' doesn't contain valid ELF Magic!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_ident[EI_CLASS] != ELFCLASS32) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF File '%s' is not a ELF32 file!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_ident[EI_DATA] != ELFDATA2LSB) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 File '%s' doesn't use Little-Endian!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_ident[EI_VERSION] != EV_CURRENT) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 File '%s' doesn't use supported ELF version!\n" COLOR_RESET, name);
		return false;
	}

	if (ehdr->e_ehsize != sizeof(Elf32_Ehdr)) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 File '%s' has invalid header size!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_type != ET_DYN) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 File '%s' isnt a shared library!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_machine == EM_NONE) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' specifies an unknown machine!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_version != EV_CURRENT) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' doesn't use supported ELF version!\n" COLOR_RESET, name);
		return false;
	}

	if (ehdr->e_phnum == PN_XNUM){
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' uses unsupported Extended Program Header numbering!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_phnum == 0) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' doesn't contain any program headers!\n" COLOR_RESET, name);
		return false;
	}

	if (ehdr->e_phentsize != sizeof(Elf32_Phdr)) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' specifies invalid Program Header size!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_phoff >= size) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains invalid Program Header offset!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_phnum > (UINT64_MAX - ehdr->e_phoff) / sizeof(Elf32_Phdr)) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains invalid program header count!\n" COLOR_RESET, name);
		return false;
	}
	if (ehdr->e_phnum > (size - ehdr->e_phoff) / sizeof(Elf32_Phdr)) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains invalid program header offset!\n" COLOR_RESET, name);
		return false;
	}

	Elf32_Phdr phdr_dynamic = {0};
	size_t phdr_load_count = 0;
	size_t phdr_dyn_count = 0;

	for (Elf32_Half i = 0; i < ehdr->e_phnum; i++) {
		Elf32_Phdr p;
		memcpy(&p, ((uint8_t*)data + ehdr->e_phoff) + (i*sizeof(Elf32_Phdr)), sizeof(p));

		if (p.p_type != PT_NULL) {
			if (p.p_filesz > UINT32_MAX - p.p_offset) {
				if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains invalid data size! (in program header %d)\n" COLOR_RESET, name, i);
				return false;
			}
			if (p.p_filesz + p.p_offset > size) {
				if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains invalid data offset or size! (in program header %d)\n" COLOR_RESET, name, i);
				return false;
			}

			if (p.p_memsz > UINT32_MAX - p.p_vaddr) {
				if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains overflowing memory size! (in program header %d)\n" COLOR_RESET, name, i);
				return false;
			}
			if (p.p_filesz > p.p_memsz) {
				if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains invalid file/memory! (in program header %d)\n" COLOR_RESET, name, i);
				return false;
			}

			if (p.p_align > 1) {
				if ((p.p_vaddr % p.p_align != p.p_offset % p.p_align)) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains invalid alignment usage! (in program header %d)\n" COLOR_RESET, name, i);
					return false;
				}
				if ((p.p_align & (p.p_align - 1)) != 0) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains invalid alignment! (in program header %d)\n" COLOR_RESET, name, i);
					return false;
				}
			}

			switch (p.p_type) {
				case PT_LOAD: phdr_load_count++; break;
				case PT_PHDR: {
					if (p.p_offset != ehdr->e_phoff || p.p_filesz < ehdr->e_phnum * sizeof(Elf32_Phdr)) {
						if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains invalid PT_PHDR! (in program header %d)\n" COLOR_RESET, name, i);
						return false;
					}
					
					break;
				}
				case PT_DYNAMIC: {
					phdr_dyn_count++;
					if (phdr_dyn_count > 1) {
						if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains multiple PT_DYNAMIC headers! (in program header %d)\n" COLOR_RESET, name, i);
						return false;
					}

					if (p.p_filesz % sizeof(Elf32_Dyn) != 0) {
						if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains invalid PT_DYNAMIC headers! (in program header %d)\n" COLOR_RESET, name, i);
						return false;
					}

					phdr_dynamic = p;
					break;
				}

				default: break;
			}
		}
	}

	if (phdr_load_count < 1) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains no PT_LOAD headers!\n" COLOR_RESET, name);
		return false;
	}
	if (phdr_dyn_count < 1) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains no PT_DYNAMIC header!\n" COLOR_RESET, name);
		return false;
	}

	bool phdr_dynamic_in_load = false;
    for (Elf32_Half i = 0; i < ehdr->e_phnum; i++) {
        Elf32_Phdr p;
        memcpy(&p, (data+ehdr->e_phoff) + (i*sizeof(Elf32_Phdr)), sizeof(p));
        if (p.p_type != PT_LOAD) continue;

        bool data_contained_in_load = (
			(phdr_dynamic.p_offset >= p.p_offset) &&
			(phdr_dynamic.p_filesz <= p.p_filesz) &&
			(phdr_dynamic.p_offset - p.p_offset <= p.p_filesz - phdr_dynamic.p_filesz)
		);
        bool memory_contained_in_load = (
            (phdr_dynamic.p_vaddr >= p.p_vaddr) &&
            (phdr_dynamic.p_memsz <= p.p_memsz) &&
            (phdr_dynamic.p_vaddr - p.p_vaddr <= p.p_memsz - phdr_dynamic.p_memsz)
		);

        bool mapping_match = (phdr_dynamic.p_offset - p.p_offset) == (phdr_dynamic.p_vaddr - p.p_vaddr);
        if (data_contained_in_load && memory_contained_in_load && mapping_match) {
            phdr_dynamic_in_load = true;
            break;
        }
    }

	if (!phdr_dynamic_in_load) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains PT_DYNAMIC outside of its respective PT_LOAD header\n" COLOR_RESET, name);
		return false;
	}

	return true;
}

__attribute__((unused))
static bool create_slibs_elf64(char** libs, size_t lib_count, SharedLibrary** sharedlibs, size_t* sharedlibs_count) {
	if (!libs || lib_count < 1 || !sharedlibs || !sharedlibs_count) return false;

	for (size_t i = 0; i < lib_count; i++) {
		size_t flen = 0;
        char* fdata = linker_read_file(libs[i], &flen);
        if (!fdata) {
            perror(COLOR_RED "Linker Error: Unknown IO Error!\n" COLOR_RESET);
			goto cleanup_n_fail;
        }

		if (!verify_shared_library_elf64((const char*)libs[i], fdata, flen, true)) {
			free(fdata);
			goto cleanup_n_fail;
		}

		Elf64_Ehdr* eh = (Elf64_Ehdr*)(fdata);

		*sharedlibs = realloc(*sharedlibs, (*sharedlibs_count + 1) * sizeof(SharedLibrary));
        if (!*sharedlibs) {
			free(fdata);
            perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);
			goto cleanup_n_fail;
        }
        (*sharedlibs_count)++;
        SharedLibrary* slib = &(*sharedlibs)[*sharedlibs_count - 1];
        
        memset(slib, 0, sizeof(SharedLibrary));
		slib->name = libs[i];
        slib->data = fdata;
		slib->data_len = flen;

		Elf64_Phdr phdyn = {0};
		uint8_t* dyn = NULL;
		size_t dyncount = 0;

		for (size_t i = 0; i < eh->e_phnum; i++) {
			Elf64_Phdr p;
			memcpy(&p, ((uint8_t*)fdata + eh->e_phoff) + (i * sizeof(Elf64_Phdr)), sizeof(p));
			if (p.p_type != PT_DYNAMIC) continue;

			dyn = (uint8_t*)fdata + p.p_offset;
			dyncount = p.p_filesz / sizeof(Elf64_Dyn);
			phdyn = p;
			break;
		}

		Elf64_Phdr pdyn_load = {0};
		for (size_t i = 0; i < eh->e_phnum; i++) {
			Elf64_Phdr p;
			memcpy(&p, ((uint8_t*)fdata + eh->e_phoff) + (i * sizeof(Elf64_Phdr)), sizeof(p));
			if (p.p_type != PT_LOAD) continue;

			bool data_contained_in_load = (
				(phdyn.p_offset >= p.p_offset) &&
				(phdyn.p_filesz <= p.p_filesz) &&
				(phdyn.p_offset - p.p_offset <= p.p_filesz - phdyn.p_filesz)
			);
			bool memory_contained_in_load = (
				(phdyn.p_vaddr >= p.p_vaddr) &&
				(phdyn.p_memsz <= p.p_memsz) &&
				(phdyn.p_vaddr - p.p_vaddr <= p.p_memsz - phdyn.p_memsz)
			);

			bool mapping_match = (phdyn.p_offset - p.p_offset) == (phdyn.p_vaddr - p.p_vaddr);
			if (data_contained_in_load && memory_contained_in_load && mapping_match) {
				pdyn_load = p;
				break;
			}
		}

		uint8_t* dynsym = NULL;
		for (size_t i = 0; i < dyncount; i++) {
			Elf64_Dyn d;
			memcpy(&d, dyn + (i*sizeof(Elf64_Dyn)), sizeof(d));

			switch (d.d_tag) {
				case DT_STRTAB: slib->dynstr = pdyn_load.p_offset + (d.d_un.d_ptr - pdyn_load.p_vaddr); break;
				case DT_SYMTAB: dynsym = pdyn_load.p_offset + (d.d_un.d_ptr - pdyn_load.p_vaddr); break;
				default: break;
			}
		}


	}

	return true;
	cleanup_n_fail: {
		return false;
	}
}

static bool create_ofiles(char** input_files, size_t input_file_count, ObjectFile** objfiles, size_t* objfile_count, size_t* machine, size_t* class, SectionOrder* order) {
	if (!input_files || input_file_count < 1 || !objfiles || !objfile_count || !order) return false;

	// Read all files
    for (size_t i = 0; i < input_file_count; i++) {
        size_t flen = 0;
        char* fdata = linker_read_file(input_files[i], &flen);
        if (!fdata) {
            perror(COLOR_RED "Linker Error: Unknown IO Error!\n" COLOR_RESET);
			goto cleanup_n_fail;
        }

		if (!verify_raw_ofile((const char*)input_files[i], fdata, flen, true)) {
			free(fdata);
			goto cleanup_n_fail;
		}

        // Read and fill ObjectFile structure
        Elf64_Ehdr* eh = (Elf64_Ehdr*)(fdata);

        if (i == 0) {
			if (machine) *machine = eh->e_machine;
			if (class) *class = eh->e_ident[EI_CLASS];
		}
        if (eh->e_shnum == 0) continue;

        *objfiles = realloc(*objfiles, (*objfile_count + 1) * sizeof(ObjectFile));
        if (!*objfiles) {
			free(fdata);
            perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);
			goto cleanup_n_fail;
        }
        (*objfile_count)++;
        ObjectFile* ofile = &(*objfiles)[*objfile_count - 1];
        
        memset(ofile, 0, sizeof(ObjectFile));
		ofile->name = input_files[i];
        ofile->data = fdata;
		ofile->data_len = flen;

        ofile->section_count = eh->e_shnum;
        ofile->sections = ofile->section_count > 0 ? calloc(ofile->section_count, sizeof(InSection)) : NULL;
		if (!ofile->sections && ofile->section_count > 0) {
			free(fdata);
			perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);
			goto cleanup_n_fail;
		}

        Elf64_Shdr* shstrtab_sec = (Elf64_Shdr*)(fdata + eh->e_shoff + (eh->e_shstrndx * sizeof(Elf64_Shdr)));
        char* shstrtab = fdata + shstrtab_sec->sh_offset;
        
        for (size_t j = 0; j < eh->e_shnum; j++) {
            // Resolve Sections
            Elf64_Shdr* sh = (Elf64_Shdr*)(fdata + eh->e_shoff + (j * sizeof(Elf64_Shdr)));
			
            char* name = (char*)(shstrtab + sh->sh_name);

            InSection* sec = &ofile->sections[j];
            sec->name = name;
            sec->sh = *sh;

            if (sh->sh_flags & SHF_ALLOC && i == 0) {
                // load the order of the first file
                char** nptr_order_names = realloc(order->names, sizeof(char*) * (order->count + 1));
				if (!nptr_order_names) {
					free(fdata);
					perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);
					goto cleanup_n_fail;
				}

				order->names = nptr_order_names;
                order->names[order->count] = strdup(name);
                order->count++;
            } else if (sh->sh_flags & SHF_ALLOC) {
                bool found = false;
                for (size_t k = 0; k < order->count; k++) {
                    if (strcmp(name, order->names[k]) == 0) { found = true; break; }
                }
                if (!found) {
                    char** nptr_order_names = realloc(order->names, sizeof(char*) * (order->count + 1));
					if (!nptr_order_names) {
						free(fdata);
						perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);
						goto cleanup_n_fail;
					}

					order->names = nptr_order_names;
					order->names[order->count] = strdup(name);
					order->count++;
                }
            }

            if (!(sh->sh_type & SHT_NOBITS) && sh->sh_size > 0) sec->data = (uint8_t*)(fdata + sh->sh_offset);
            else sec->data = NULL;

            // Load symbol table
            if (sh->sh_type == SHT_SYMTAB) {
                Elf64_Sym* symbols = (Elf64_Sym*)(fdata + sh->sh_offset);
                ofile->symbol_count = sh->sh_size / sh->sh_entsize;

				ofile->symbols = (ObjectSymbol*)calloc(ofile->symbol_count, sizeof(ObjectSymbol));
				if (!ofile->symbols) {
					free(fdata);
					perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);
					goto cleanup_n_fail;
				}

				for (size_t sidx = 0; sidx < ofile->symbol_count; sidx++) {
					ObjectSymbol* s = &ofile->symbols[sidx];
					s->sym = symbols[sidx];

					unsigned char bind = ELF64_ST_BIND(s->sym.st_info);
					s->vis = bind == STB_GLOBAL ? SYM_VIS_GLOBAL : SYM_VIS_LOCAL;
					if (s->sym.st_shndx == SHN_UNDEF && s->vis == SYM_VIS_GLOBAL) s->vis = SYM_VIS_EXTERNAL;
					if (s->vis == SYM_VIS_EXTERNAL) ofile->external_symbol_count++;

					s->section = &ofile->sections[s->sym.st_shndx >= ofile->section_count ? 0 : s->sym.st_shndx];
				}

                Elf64_Shdr* strsec = (Elf64_Shdr*)(fdata + eh->e_shoff + sh->sh_link * eh->e_shentsize);
                ofile->strtab = fdata + strsec->sh_offset;
            }

            if (sh->sh_type == SHT_RELA) {
				InRelocation* irel = &ofile->relas[ofile->rela_count++];
                irel->rela = (Elf64_Rela*)(fdata + sh->sh_offset);
				irel->rela_count = sh->sh_size / sh->sh_entsize;
				irel->sec = sh;
				irel->isec = sec;
            }
        }
    }

	return true;

	cleanup_n_fail: {
		free_objfile(*objfiles, *objfile_count);
		
		for (size_t i = 0; i < order->count; i++) {
			if (order->names[i]) free(order->names[i]);
		}
		if (order->names) free(order->names);
		order->names = NULL;
		order->count = 0;
		
		return false;
	}
}

static bool precompute_addresses(SectionOrder* order, OutSection* outsecs, ObjectFile* objfiles, size_t objfile_count, size_t* vaddr, size_t* file_off, bool const_outsec_alignment) {
	if (!order || !outsecs || !objfiles || objfile_count < 1 || !vaddr || !file_off) return false;

	size_t const_align = 0;
	if (const_outsec_alignment) {
		for (size_t a = 0; a < objfile_count; a++) {
            for (size_t b = 0; b < objfiles[a].section_count; b++) {
                InSection* s = &objfiles[a].sections[b];
				const_align = max(const_align, s->sh.sh_addralign);
            }
        }
	}

	for (size_t i = 0; i < order->count; i++) {
        const char* name = order->names[i];
        OutSection* osec = &outsecs[i];
        osec->name = (char*)name;

		bool alloc = true;

        // Compute total size and merge
		size_t off = 0;
        for (size_t a = 0; a < objfile_count; a++) {
            for (size_t b = 0; b < objfiles[a].section_count; b++) {
                InSection* s = &objfiles[a].sections[b];
                if (strcmp(s->name, name) == 0) {
					osec->size += s->sh.sh_size;
					if (s->sh.sh_type == SHT_NOBITS) alloc = false;

					osec->max_align = const_outsec_alignment ? const_align : max(osec->max_align, s->sh.sh_addralign);
                    osec->padded_size = off;
                    osec->sh_flags = s->sh.sh_flags;
                    osec->sh_type = s->sh.sh_type;
					osec->memalign = osec->max_align;

                    s->loaded_off = align_up(*file_off, osec->memalign) + off;
                    s->loaded_vaddr = align_up(*vaddr, osec->memalign) + off;
                    
                    off += s->sh.sh_size;
				}
            }
        }

        if (osec->size == 0) continue;

        // allocate
        if (alloc) {
			osec->buffer = malloc(osec->size);
			if (!osec->buffer) {
				perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);
				goto cleanup_n_fail;
				return false;
			}
		} else osec->buffer = NULL;

        // finalize output offsets
		*vaddr = align_up(*vaddr, osec->memalign);
		*file_off = align_up(*file_off, osec->memalign);
		
        osec->padded_size = align_up(osec->size, osec->max_align);
        osec->out_offset = *file_off;
        osec->out_vaddr = *vaddr;
        *file_off += osec->padded_size;

        *vaddr += off;
    }

	return true;

	cleanup_n_fail: {
		for (size_t i = 0; i < order->count; i++) {
       		OutSection* osec = &outsecs[i];

			if (osec->buffer) free(osec->buffer);
			osec->buffer = NULL;
		}

		return false;
	}
}

static void fix_outsections_addresses_n_offsets(SectionOrder* order, OutSection* outsecs, ObjectFile* objfiles, size_t objfile_count, size_t* vaddr, size_t* file_off) {
	if (!order || !outsecs || !objfiles || objfile_count < 1 || !vaddr || !file_off) return;
	
	for (size_t i = 0; i < order->count; i++) {
        OutSection* osec = &outsecs[i];

        size_t off = 0;
        for (size_t a = 0; a < objfile_count; a++) {
            for (size_t b = 0; b < objfiles[a].section_count; b++) {
                InSection* s = &objfiles[a].sections[b];
                if (strcmp(s->name, osec->name) == 0) {
                    s->loaded_off = align_up(*file_off, osec->memalign) + off;
                    s->loaded_vaddr = align_up(*vaddr, osec->memalign) + off;
                    
                    off += s->sh.sh_size;
                }
            }
        }

        // finalize output offsets
		*vaddr = align_up(*vaddr, osec->memalign);
		*file_off = align_up(*file_off, osec->memalign);

        osec->out_offset = *file_off;
        osec->out_vaddr = *vaddr;
		
        *file_off += osec->padded_size;
        *vaddr += off;
    }
}

static void merge_outsections(SectionOrder* order, OutSection* outsecs, ObjectFile* objfiles, size_t objfile_count) {
	if (!order || !outsecs || !objfiles || objfile_count < 1) return;

	for (size_t i = 0; i < order->count; i++) {
        OutSection* osec = &outsecs[i];

		if (osec->sh_type == SHT_NOBITS || !osec->buffer) continue;

        size_t off = 0;
        for (size_t a = 0; a < objfile_count; a++) {
            for (size_t b = 0; b < objfiles[a].section_count; b++) {
                InSection* s = &objfiles[a].sections[b];
                if (strcmp(s->name, osec->name) == 0) {
                    if (s->data) memcpy(osec->buffer + off, s->data, s->sh.sh_size);
                    off += s->sh.sh_size;
                }
            }
        }
    }
}

static bool resolve_extern_symbols(ObjectFile* objfiles, size_t objfile_count) {
	if (!objfiles || objfile_count < 1) return false;

	for (size_t i = 0; i < objfile_count; i++) {
		ObjectFile* ofile = &objfiles[i];
		for (size_t j = 1; j < ofile->symbol_count; j++) { // First symbol is NULL
			ObjectSymbol* osym = &ofile->symbols[j];
			Elf64_Sym* sym = &osym->sym;
			const char* name = ofile->strtab + sym->st_name;

			if (osym->vis == SYM_VIS_EXTERNAL) {
				bool found = false;

				for (size_t k = 0; k < objfile_count; k++) {
					ObjectFile* ext_ofile = &objfiles[k];

					bool found_osym = false;
					for (size_t l = 0; l < ext_ofile->symbol_count; l++) {
						ObjectSymbol* ext_osym = &ext_ofile->symbols[l];
						Elf64_Sym* ext_sym = &ext_osym->sym;
						if (ext_sym->st_name > ext_ofile->data_len) continue;
						
						const char* ext_name = ext_sym->st_name + ext_ofile->strtab;
						if (strcmp(name, ext_name) == 0 && ext_osym->vis == SYM_VIS_GLOBAL) {
							sym->st_value = ext_sym->st_value;
							sym->st_size = ext_sym->st_size;
							sym->st_info = ext_sym->st_info;
							sym->st_other = ext_sym->st_other;
							
							osym->section = ext_osym->section;

							found = true;
							found_osym = true;
							break;
						}
					}

					if (found_osym) break;
				}

				if (!found) {
					fprintf(stderr, COLOR_RED "Linker Error: Symbol '%s' couldn't be resolved!\n" COLOR_RESET, name);
					return false;
				}
			}
		}
	}

	return true;
}

static bool pac_link_elf64(char* entry, char* outfile, char** input_files, size_t input_file_count, LinkerArgs args) {
    if (!input_files || input_file_count == 0 || !outfile) {
        fprintf(stderr, COLOR_RED "Linker Error: No input/output files provided!\n" COLOR_RESET);
        return false;
    }

    ObjectFile* objfiles = NULL;
    size_t objfile_count = 0;
    SectionOrder order = {0};

    size_t machine;
    if (!create_ofiles(input_files, input_file_count, &objfiles, &objfile_count, &machine, NULL, &order)) return false;
    
    size_t total_sections = order.count + 4; // Sections + NULL, SHSTRTAB, SYMTAB, STRTAB

    OutSection* outsecs = calloc(order.count, sizeof(OutSection));
	if (!outsecs) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);

		free_objfile(objfiles, objfile_count);
		return false;
	}

    size_t section_count = order.count;
    size_t vaddr = args.base_vaddr + PAGE_SIZE;
    size_t file_off = sizeof(Elf64_Ehdr) + (total_sections * sizeof(Elf64_Shdr));

    // Precompute all addresses
    if (!precompute_addresses(&order, outsecs, objfiles, objfile_count, &vaddr, &file_off, false)) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        free_objfile(objfiles, objfile_count);
        return false;
	}

	// Resolve Symbols
	if (!resolve_extern_symbols(objfiles, objfile_count)) {
		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        free_objfile(objfiles, objfile_count);
        return false;
	}

	// Precompute PHdrs Count and Recompute Memory Alignment
	size_t phdr_count = 1;
	Elf64_Phdr* program_headers = calloc(order.count+1, sizeof(Elf64_Phdr)); // +1 For headers
	if (!program_headers) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        free_objfile(objfiles, objfile_count);
        return false;
	}

	bool page_align_next = true;
	for (size_t i = 0; i < order.count; i++) { // Broken PHdrs used only for the sole purpose of precomputation, its overwritten later with proper phdrs
		OutSection* osec = &outsecs[i];
		Elf64_Phdr ophdr_R = {0};
		Elf64_Phdr* ophdr = &ophdr_R;

		if (page_align_next) {
			osec->memalign = align_up(osec->max_align, PAGE_SIZE);
			page_align_next = false;
		}

		if (osec->sh_flags & SHF_ALLOC && osec->sh_flags & SHF_EXECINSTR && osec->sh_type == SHT_PROGBITS) {
			// Force Current Page Alignment
			osec->memalign = align_up(osec->max_align, PAGE_SIZE);
			
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_X | PF_R;
			ophdr->p_align = PAGE_SIZE;

			page_align_next = true;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_type == SHT_NOBITS) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = 0;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = 0;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_W | PF_R;
			ophdr->p_align = PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_flags & SHF_WRITE) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_W | PF_R;
			ophdr->p_align = PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_R;
			ophdr->p_align = PAGE_SIZE;
		} else {
			continue;
		}

		bool merged = false;
		for (size_t j = 1; j < phdr_count; j++) {
			Elf64_Phdr* p = &program_headers[j];
			if (p->p_vaddr + p->p_memsz <= ophdr->p_vaddr && p->p_flags == ophdr->p_flags && p->p_type == ophdr->p_type) {
				if (p->p_filesz == 0 || ophdr->p_filesz == 0) {
					// .bss merged if contiguous
					if (p->p_vaddr + p->p_memsz == ophdr->p_vaddr) {
						p->p_memsz += ophdr->p_memsz;
						p->p_align = max(p->p_align, ophdr->p_align);
						merged = true;
					}
				} else if (p->p_filesz + p->p_offset == ophdr->p_offset) {
					p->p_align = max(p->p_align, ophdr->p_align);
					p->p_memsz += ophdr->p_memsz;
					p->p_filesz += ophdr->p_filesz;
					merged = true;
				}
			} 
		}
		if (!merged) program_headers[phdr_count++] = ophdr_R;
	}

	// Pass-2 to fix Section Offsets and Virtual Addresses
	file_off = sizeof(Elf64_Ehdr) + (total_sections * sizeof(Elf64_Shdr)) + (phdr_count * sizeof(Elf64_Phdr));
	vaddr = args.base_vaddr + PAGE_SIZE;
	fix_outsections_addresses_n_offsets(&order, outsecs, objfiles, objfile_count, &vaddr, &file_off);

	// Resolve Relocations
	for (size_t i = 0; i < objfile_count; i++) {
		ObjectFile* ofile = &objfiles[i];
		if (ofile->rela_count <= 0) continue;
		for (size_t j = 0; j < ofile->rela_count; j++) {
			InRelocation* irel = &ofile->relas[j];
			resolve_relocs(irel, ofile, j);
		}
	}

	// Merge
	merge_outsections(&order, outsecs, objfiles, objfile_count);

    size_t shstrtab_size = 1;
    for (size_t i = 0; i < section_count; i++) {
        shstrtab_size += strlen(outsecs[i].name) + 1;
    }
    shstrtab_size += 10 + 8 + 8; // .shstrtab, .symtab, .strtab
    char* shstrtab = malloc(shstrtab_size);
    if (!shstrtab) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		free(program_headers);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        free_objfile(objfiles, objfile_count);
        return false;
    }
    size_t shstrtab_off = 1;

	for (size_t i = 0; i < section_count; i++) {
        strcpy(&shstrtab[shstrtab_off], outsecs[i].name);
        outsecs[i].sh_name_off = shstrtab_off;
        shstrtab_off += strlen(outsecs[i].name) + 1;
    }

    size_t strtab_size = 1; // first byte is null
	size_t local_syms = 0;
	size_t global_syms = 0;
    for (size_t i = 0; i < objfile_count; i++) {
        for (size_t j = 1; j < objfiles[i].symbol_count; j++) { // First symbol is NULL
			ObjectSymbol* osym = &objfiles[i].symbols[j];
			if (osym->vis == SYM_VIS_EXTERNAL) continue; // Repeated Symbol

            const char* name = objfiles[i].strtab + osym->sym.st_name;
            strtab_size += strlen(name) + 1;

			// Now also find out local and global symbols
			if (osym->vis == SYM_VIS_LOCAL) local_syms++;
			else global_syms++;
        }
    }
    
	char* strtab = malloc(strtab_size);
	if (!strtab) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		free(shstrtab);
		free(program_headers);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        free_objfile(objfiles, objfile_count);
        return false;
	}
    size_t strtab_off = 1;

    OutSection shstr_section = {0};
	shstrtab[0] = '\0';
	shstrtab[shstrtab_size-1] = '\0';

    shstr_section.name = ".shstrtab";
    shstr_section.buffer = (uint8_t*)shstrtab;
    shstr_section.size = shstrtab_size;
    shstr_section.padded_size = shstrtab_size;
    shstr_section.max_align = 1;
    shstr_section.sh_name_off = shstrtab_off;
    shstr_section.sh_type = SHT_STRTAB;
    strcpy(&shstrtab[shstrtab_off], ".shstrtab");
    shstrtab_off += 10;
    size_t shstr_index = section_count+1; // index in section header table
    file_off = align_up(file_off, shstr_section.max_align);
    shstr_section.out_offset = file_off;
    file_off += shstr_section.padded_size;

    // Resolve symbols
    size_t total_symbols = 1 + local_syms + global_syms; // +1 for NULL
    Elf64_Sym* outsyms = calloc(total_symbols, sizeof(Elf64_Sym));
	if (!outsyms) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		free(strtab);
		free(shstrtab);
		free(program_headers);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        free_objfile(objfiles, objfile_count);
        return false;
	}

    size_t lsym_index = 1;
	size_t gsym_index = 1 + local_syms;
	uint64_t entry_vaddr = 0;
	bool found_entry = false;
	
	if (entry == NULL) {
		entry = "_start";
		printf(COLOR_YELLOW "Linker Warning: No Entry Label Specified, Defaulting to '_start'\n" COLOR_RESET);
	}

    for (size_t i = 0; i < objfile_count; i++) {
        ObjectFile* ofile = &objfiles[i];
        for (size_t j = 1; j < ofile->symbol_count; j++) { // First symbol is NULL
			ObjectSymbol* osym = &ofile->symbols[j];
			if (osym->vis == SYM_VIS_EXTERNAL) continue; // Repeated Symbol

			size_t* sidx = osym->vis == SYM_VIS_LOCAL ? &lsym_index : &gsym_index;

            Elf64_Sym* insym = &osym->sym;
            Elf64_Sym* outsym = &outsyms[*sidx];

            // copy basic fields
            outsym->st_info = insym->st_info;
            outsym->st_other = insym->st_other;
            outsym->st_size = insym->st_size;

            // remap section index
            if (insym->st_shndx < SHN_LORESERVE) {
                // find the output section that matches input section
                InSection* sec = osym->section;
                for (size_t k = 0; k < section_count; k++) {
                    if (strcmp(sec->name, outsecs[k].name) == 0) {
                        outsym->st_shndx = k + 1;
                        break;
                    }
                }
            } else {
                outsym->st_shndx = insym->st_shndx; // e.g., SHN_UNDEF
            }

			const char* name = ofile->strtab + insym->st_name;

            // remap symbol value
            if (outsym->st_shndx != SHN_UNDEF)
                outsym->st_value = ofile->sections[insym->st_shndx].loaded_vaddr + insym->st_value;
            else
                outsym->st_value = 0;

            // copy name to output strtab
            outsym->st_name = strtab_off;
            strcpy(&strtab[strtab_off], name);
            strtab_off += strlen(name) + 1;

			if (insym->st_shndx < SHN_LORESERVE && strcmp(name, entry) == 0 && !found_entry) {
				entry_vaddr = ofile->sections[insym->st_shndx].loaded_vaddr + insym->st_value;
				found_entry = true;
			}

            (*sidx)++;
        }
    }

	if (!found_entry) {
		char* esname = NULL;
		for (size_t i = 0; i < order.count; i++) {
			OutSection* osec = &outsecs[i];
			if (osec->sh_type == SHT_PROGBITS) {
				entry_vaddr = osec->out_vaddr;
				esname = osec->name;
				break;
			}
		}

		if (esname)
			printf(COLOR_YELLOW "Linker Warning: Could not find any entry that matches '%s', using base virtual address of '%s' section\n" COLOR_RESET, entry, esname);
		else
			printf(COLOR_YELLOW "Linker Warning: Could not find any entry that matches '%s' or any PROGBITS section, using base virtual address of executable\n" COLOR_RESET, entry);
	}

    OutSection sym_section = {0};
    sym_section.name = ".symtab";sym_section.sh_info = local_syms + 1; // First global sym
	
    sym_section.buffer = (uint8_t*)outsyms;
    sym_section.size = total_symbols * sizeof(Elf64_Sym);
    sym_section.padded_size = sym_section.size;
    sym_section.max_align = 8; // ELF64 alignment for symbols
    sym_section.sh_name_off = shstrtab_off;
    sym_section.sh_type = SHT_SYMTAB;
    sym_section.capacity = total_symbols; // used as total count
    strcpy(&shstrtab[shstrtab_off], ".symtab");
    shstrtab_off += 8;
    file_off = align_up(file_off, sym_section.max_align);
    sym_section.out_offset = file_off;
    file_off += sym_section.padded_size;
    size_t symtab_idx = shstr_index + 1;

    OutSection str_section = {0};
	strtab[0] = '\0';
	strtab[strtab_size-1] = '\0';

    str_section.name = ".strtab";
    str_section.buffer = (uint8_t*)strtab;
    str_section.size = strtab_size;
    str_section.padded_size = strtab_size;
    str_section.max_align = 1;
    str_section.sh_name_off = shstrtab_off;
    str_section.sh_type = SHT_STRTAB;
    strcpy(&shstrtab[shstrtab_off], ".strtab");
    shstrtab_off += 8;
    file_off = align_up(file_off, str_section.max_align);
    str_section.out_offset = file_off;
    file_off += str_section.padded_size;
    size_t strtab_idx = symtab_idx + 1;

	// Program Headers
	phdr_count = 0;
	
	Elf64_Phdr* hdr_phdr = &program_headers[phdr_count++];
	hdr_phdr->p_type = PT_LOAD;
	hdr_phdr->p_offset = 0x0;
	hdr_phdr->p_vaddr = 0x400000;
	hdr_phdr->p_paddr = 0;
	hdr_phdr->p_flags = PF_R;
	hdr_phdr->p_align = PAGE_SIZE;

	for (size_t i = 0; i < order.count; i++) {
		OutSection* osec = &outsecs[i];
		Elf64_Phdr ophdr_R = {0};
		Elf64_Phdr* ophdr = &ophdr_R;

		if (osec->sh_flags & SHF_ALLOC && osec->sh_flags & SHF_EXECINSTR && osec->sh_type == SHT_PROGBITS) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_X | PF_R;
			ophdr->p_align = PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_type == SHT_NOBITS) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = 0;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = 0;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_W | PF_R;
			ophdr->p_align = PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_flags & SHF_WRITE) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_W | PF_R;
			ophdr->p_align = PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_R;
			ophdr->p_align = PAGE_SIZE;
		} else {
			continue;
		}

		bool merged = false;
		for (size_t j = 1; j < phdr_count; j++) {
			Elf64_Phdr* p = &program_headers[j];
			if (p->p_vaddr + p->p_memsz <= ophdr->p_vaddr && p->p_flags == ophdr->p_flags && p->p_type == ophdr->p_type) {
				if (p->p_filesz == 0 || ophdr->p_filesz == 0) {
					// .bss merged if contiguous
					if (p->p_vaddr + p->p_memsz == ophdr->p_vaddr) {
						p->p_memsz += ophdr->p_memsz;
						p->p_align = max(p->p_align, ophdr->p_align);
						merged = true;
					}
				} else if (p->p_filesz + p->p_offset == ophdr->p_offset) {
					p->p_align = max(p->p_align, ophdr->p_align);
					p->p_memsz += ophdr->p_memsz;
					p->p_filesz += ophdr->p_filesz;
					merged = true;
				}
			} 
		}
		
		if (!merged) program_headers[phdr_count++] = ophdr_R;
	}

	// EHdr
    Elf64_Ehdr eh = {0};
    memcpy(eh.e_ident, ELFMAG, SELFMAG);
    eh.e_ident[EI_CLASS] = ELFCLASS64;
    eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_type = ET_EXEC;
    eh.e_machine = (Elf64_Half)machine;
    eh.e_version = EV_CURRENT;
    eh.e_entry = entry_vaddr; // entry point
    eh.e_ehsize = sizeof(Elf64_Ehdr);
    eh.e_shentsize = sizeof(Elf64_Shdr);
    eh.e_shnum = total_sections;
    eh.e_shoff = sizeof(Elf64_Ehdr) + (sizeof(Elf64_Phdr) * phdr_count);
    eh.e_shstrndx = shstr_index;
	eh.e_phentsize = sizeof(Elf64_Phdr);
	eh.e_phnum = phdr_count;
	eh.e_phoff = sizeof(Elf64_Ehdr);

	hdr_phdr->p_filesz = sizeof(Elf64_Ehdr) + (sizeof(Elf64_Phdr) * phdr_count);
	hdr_phdr->p_memsz = align_up(sizeof(Elf64_Ehdr) + (sizeof(Elf64_Phdr) * phdr_count), 0x10);
    
    FILE* f = fopen(outfile, "wb");
    if (!f) {
		perror(COLOR_RED "Linker Error: Failed to open output file!\n" COLOR_RESET);

		free(outsyms);
		free(strtab);
		free(shstrtab);
		free(program_headers);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        free_objfile(objfiles, objfile_count);
        return false;
    }

    fwrite(&eh, sizeof(eh), 1, f);

	fwrite(program_headers, sizeof(Elf64_Phdr), phdr_count, f);
	free(program_headers);

    Elf64_Shdr* shdrs = calloc(total_sections, sizeof(Elf64_Shdr));
    if (!shdrs) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		fclose(f);

		free(outsyms);
		free(strtab);
		free(shstrtab);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        free_objfile(objfiles, objfile_count);
        return false;
    }
	fwrite(shdrs, sizeof(Elf64_Shdr), total_sections, f);

    for (size_t i = 0; i < section_count; i++) {
        fseek(f, outsecs[i].out_offset, SEEK_SET);
        if (outsecs[i].buffer && outsecs[i].size > 0) fwrite(outsecs[i].buffer, 1, outsecs[i].size, f);
        if (outsecs[i].sh_type != SHT_NOBITS && outsecs[i].padded_size > outsecs[i].size) {
            for (size_t j = 0; j < (outsecs[i].padded_size - outsecs[i].size); j++) {
                fwrite("\0", 1, 1, f);
            }
        }
    }

    fseek(f, shstr_section.out_offset, SEEK_SET);
    fwrite(shstr_section.buffer, 1, shstr_section.size, f);
    if (shstr_section.padded_size > shstr_section.size) {
        for (size_t i = 0; i < (shstr_section.padded_size - shstr_section.size); i++) {
            fwrite("\0", 1, 1, f);
        }
    }

    fseek(f, sym_section.out_offset, SEEK_SET);
    fwrite(sym_section.buffer, 1, sym_section.size, f);
    if (sym_section.padded_size > sym_section.size) {
        for (size_t i = 0; i < (sym_section.padded_size - sym_section.size); i++) {
            fwrite("\0", 1, 1, f);
        }
    }

    fseek(f, str_section.out_offset, SEEK_SET);
    fwrite(str_section.buffer, 1, str_section.size, f);
    if (str_section.padded_size > str_section.size) {
        for (size_t i = 0; i < (str_section.padded_size - str_section.size); i++) {
            fwrite("\0", 1, 1, f);
        }
    }

    for (size_t i = 1; i < section_count+1; i++) {
        shdrs[i].sh_name = outsecs[i-1].sh_name_off;
        shdrs[i].sh_type = outsecs[i-1].sh_type;
        shdrs[i].sh_flags = outsecs[i-1].sh_flags;
        shdrs[i].sh_offset = outsecs[i-1].out_offset;
        shdrs[i].sh_addr = outsecs[i-1].out_vaddr;
        shdrs[i].sh_size = outsecs[i-1].padded_size;
        shdrs[i].sh_addralign = outsecs[i-1].max_align;
    }
	
    // .shstrtab header
    shdrs[shstr_index].sh_name = shstr_section.sh_name_off;
    shdrs[shstr_index].sh_type = shstr_section.sh_type;
    shdrs[shstr_index].sh_flags = shstr_section.sh_flags;
    shdrs[shstr_index].sh_offset = shstr_section.out_offset;
    shdrs[shstr_index].sh_addr = shstr_section.out_vaddr;
    shdrs[shstr_index].sh_size = shstr_section.padded_size;
    shdrs[shstr_index].sh_addralign = shstr_section.max_align;

    // .symtab header
    shdrs[symtab_idx].sh_name = sym_section.sh_name_off;
    shdrs[symtab_idx].sh_type = sym_section.sh_type;
    shdrs[symtab_idx].sh_flags = sym_section.sh_flags;
    shdrs[symtab_idx].sh_offset = sym_section.out_offset;
    shdrs[symtab_idx].sh_addr = sym_section.out_vaddr;
    shdrs[symtab_idx].sh_size = sym_section.padded_size;
    shdrs[symtab_idx].sh_addralign = sym_section.max_align;
    shdrs[symtab_idx].sh_link = strtab_idx;
    shdrs[symtab_idx].sh_info = sym_section.sh_info;
    shdrs[symtab_idx].sh_entsize = sizeof(Elf64_Sym);

    // .strtab header
    shdrs[strtab_idx].sh_name = str_section.sh_name_off;
    shdrs[strtab_idx].sh_type = str_section.sh_type;
    shdrs[strtab_idx].sh_flags = str_section.sh_flags;
    shdrs[strtab_idx].sh_offset = str_section.out_offset;
    shdrs[strtab_idx].sh_addr = str_section.out_vaddr;
    shdrs[strtab_idx].sh_size = str_section.padded_size;
    shdrs[strtab_idx].sh_addralign = str_section.max_align;

    fseek(f, eh.e_shoff, SEEK_SET);
    fwrite(shdrs, sizeof(Elf64_Shdr), total_sections, f);
	
	free(shdrs);
	fclose(f);

	free(outsyms);
	free(strtab);
	free(shstrtab);

	for (size_t i = 0; i < order.count; i++) {
		if (outsecs[i].buffer) free(outsecs[i].buffer);
		if (order.names[i]) free(order.names[i]);
	}
	free(order.names);
	free(outsecs);

	free_objfile(objfiles, objfile_count);
    return true;
}

static bool pac_link_elf32(char* entry, char* outfile, char** input_files, size_t input_file_count, LinkerArgs args) {
    if (!input_files || input_file_count == 0 || !outfile) {
        fprintf(stderr, COLOR_RED "Linker Error: No input/output files provided!\n" COLOR_RESET);
        return false;
    }

    ObjectFile* objfiles = NULL;
    size_t objfile_count = 0;
    SectionOrder order = {0};

    size_t machine;
    if (!create_ofiles(input_files, input_file_count, &objfiles, &objfile_count, &machine, NULL, &order)) return false;
    
    size_t total_sections = order.count + 4; // Sections + NULL, SHSTRTAB, SYMTAB, STRTAB

    OutSection* outsecs = calloc(order.count, sizeof(OutSection));
	if (!outsecs) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		for (size_t i = 0; i < order.count; i++) {
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);

		free_objfile(objfiles, objfile_count);
		return false;
	}

    size_t section_count = order.count;
    size_t vaddr = args.base_vaddr + PAGE_SIZE;
    size_t file_off = sizeof(Elf64_Ehdr) + (total_sections * sizeof(Elf64_Shdr));

    // Precompute all addresses
    if (!precompute_addresses(&order, outsecs, objfiles, objfile_count, &vaddr, &file_off, false)) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

		free_objfile(objfiles, objfile_count);
	}

	// Resolve Symbols
	if (!resolve_extern_symbols(objfiles, objfile_count)) {
		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        free_objfile(objfiles, objfile_count);
        return false;
	}

	// Precompute PHdrs Count and Recompute Memory Alignment
	size_t phdr_count = 1;
	Elf32_Phdr* program_headers = calloc(order.count+1, sizeof(Elf32_Phdr)); // +1 For headers
	if (!program_headers) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

		free_objfile(objfiles, objfile_count);
	}

	bool page_align_next = true;
	for (size_t i = 0; i < order.count; i++) { // Broken PHdrs used only for the sole purpose of precomputation, its overwritten later with proper phdrs
		OutSection* osec = &outsecs[i];
		Elf32_Phdr ophdr_R = {0};
		Elf32_Phdr* ophdr = &ophdr_R;

		if (page_align_next) {
			osec->memalign = align_up(osec->max_align, PAGE_SIZE);
			page_align_next = false;
		}

		if (osec->sh_flags & SHF_ALLOC && osec->sh_flags & SHF_EXECINSTR && osec->sh_type == SHT_PROGBITS) {
			// Force Current Page Alignment
			osec->memalign = align_up(osec->max_align, PAGE_SIZE);
			
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_X | PF_R;
			ophdr->p_align = PAGE_SIZE;

			page_align_next = true;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_type == SHT_NOBITS) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = 0;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = 0;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_W | PF_R;
			ophdr->p_align = PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_flags & SHF_WRITE) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_W | PF_R;
			ophdr->p_align = PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_R;
			ophdr->p_align = PAGE_SIZE;
		} else {
			continue;
		}

		bool merged = false;
		for (size_t j = 1; j < phdr_count; j++) {
			Elf32_Phdr* p = &program_headers[j];
			if (p->p_vaddr + p->p_memsz <= ophdr->p_vaddr && p->p_flags == ophdr->p_flags && p->p_type == ophdr->p_type) {
				if (p->p_filesz == 0 || ophdr->p_filesz == 0) {
					// .bss merged if contiguous
					if (p->p_vaddr + p->p_memsz == ophdr->p_vaddr) {
						p->p_memsz += ophdr->p_memsz;
						p->p_align = max(p->p_align, ophdr->p_align);
						merged = true;
					}
				} else if (p->p_filesz + p->p_offset == ophdr->p_offset) {
					p->p_align = max(p->p_align, ophdr->p_align);
					p->p_memsz += ophdr->p_memsz;
					p->p_filesz += ophdr->p_filesz;
					merged = true;
				}
			} 
		}
		if (!merged)
			program_headers[phdr_count++] = ophdr_R;
	}

	// Pass-2 to fix Section Offsets and Virtual Addresses
	file_off = sizeof(Elf32_Ehdr) + (total_sections * sizeof(Elf32_Shdr)) + (phdr_count * sizeof(Elf32_Phdr));
	vaddr = args.base_vaddr + PAGE_SIZE;
	fix_outsections_addresses_n_offsets(&order, outsecs, objfiles, objfile_count, &vaddr, &file_off);

	// Resolve Relocations
	for (size_t i = 0; i < objfile_count; i++) {
		ObjectFile* ofile = &objfiles[i];
		if (ofile->rela_count <= 0) continue;
		for (size_t j = 0; j < ofile->rela_count; j++) {
			InRelocation* irel = &ofile->relas[j];
			resolve_relocs(irel, ofile, j);
		}
	}

	// Merge
	merge_outsections(&order, outsecs, objfiles, objfile_count);

    size_t shstrtab_size = 1;
    for (size_t i = 0; i < section_count; i++) {
        shstrtab_size += strlen(outsecs[i].name) + 1;
    }
    shstrtab_size += 10 + 8 + 8; // .shstrtab, .symtab, .strtab
    
	char* shstrtab = malloc(shstrtab_size);
    if (!shstrtab) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		free(program_headers);

		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

		free_objfile(objfiles, objfile_count);
		return false;
    }
    shstrtab[0] = '\0';
    size_t shstrtab_off = 1;

	for (size_t i = 0; i < section_count; i++) {
        strcpy(&shstrtab[shstrtab_off], outsecs[i].name);
        outsecs[i].sh_name_off = shstrtab_off;
        shstrtab_off += strlen(outsecs[i].name) + 1;
    }

    size_t strtab_size = 1; // first byte is null
	size_t local_syms = 0;
	size_t global_syms = 0;
    for (size_t i = 0; i < objfile_count; i++) {
        for (size_t j = 1; j < objfiles[i].symbol_count; j++) { // First symbol is NULL
			ObjectSymbol* osym = &objfiles[i].symbols[j];
			if (osym->vis == SYM_VIS_EXTERNAL) continue; // Repeated Symbol

            const char* name = objfiles[i].strtab + osym->sym.st_name;
            strtab_size += strlen(name) + 1;

			// Now also find out local and global symbols
			if (osym->vis == SYM_VIS_LOCAL) local_syms++;
			else global_syms++;
        }
    }

    char* strtab = malloc(strtab_size);
	if (!strtab) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		free(shstrtab);
		free(program_headers);

		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

		free_objfile(objfiles, objfile_count);
		return false;
	}
    size_t strtab_off = 1;

    OutSection shstr_section = {0};
	shstrtab[0] = '\0';
	shstrtab[shstrtab_size-1] = '\0';

    shstr_section.name = ".shstrtab";
    shstr_section.buffer = (uint8_t*)shstrtab;
    shstr_section.size = shstrtab_size;
    shstr_section.padded_size = shstrtab_size;
    shstr_section.max_align = 1;
    shstr_section.sh_name_off = shstrtab_off;
    shstr_section.sh_type = SHT_STRTAB;
    strcpy(&shstrtab[shstrtab_off], ".shstrtab");
    shstrtab_off += 10;
    size_t shstr_index = section_count+1; // index in section header table

    file_off = align_up(file_off, shstr_section.max_align);
    shstr_section.out_offset = file_off;
    file_off += shstr_section.padded_size;

    // Resolve symbols
    size_t total_symbols = 1 + local_syms + global_syms; // +1 for NULL
    
    Elf32_Sym* outsyms = calloc(total_symbols, sizeof(Elf32_Sym));
	if (!outsyms) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		free(strtab);
		free(shstrtab);
		free(program_headers);

		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

		free_objfile(objfiles, objfile_count);
		return false;
	}

    size_t lsym_index = 1;
	size_t gsym_index = 1 + local_syms;
	uint64_t entry_vaddr = 0;
	bool found_entry = false;
	if (entry == NULL) {
		entry = "_start";
		printf(COLOR_YELLOW "Linker Warning: No Entry Label Specified, Defaulting to '_start'\n" COLOR_RESET);
	}
    
	for (size_t i = 0; i < objfile_count; i++) {
        ObjectFile* ofile = &objfiles[i];
        for (size_t j = 1; j < ofile->symbol_count; j++) { // First symbol is NULL
			ObjectSymbol* osym = &ofile->symbols[j];
			if (osym->vis == SYM_VIS_EXTERNAL) continue; // Repeated Symbol

			size_t* sidx = osym->vis == SYM_VIS_LOCAL ? &lsym_index : &gsym_index;

            Elf64_Sym* insym = &osym->sym;
            Elf32_Sym* outsym = &outsyms[*sidx];

            // copy basic fields
            outsym->st_info = insym->st_info;
            outsym->st_other = insym->st_other;
            outsym->st_size = insym->st_size;

            // remap section index
            if (insym->st_shndx < SHN_LORESERVE) {
                // find the output section that matches input section
                InSection* sec = osym->section;
                for (size_t k = 0; k < section_count; k++) {
                    if (strcmp(sec->name, outsecs[k].name) == 0) {
                        outsym->st_shndx = k + 1;
                        break;
                    }
                }
            } else {
                outsym->st_shndx = insym->st_shndx; // e.g., SHN_UNDEF
            }

            // remap symbol value
            if (outsym->st_shndx != SHN_UNDEF)
                outsym->st_value = ofile->sections[insym->st_shndx].loaded_vaddr + insym->st_value;
            else
                outsym->st_value = 0;

            // copy name to output strtab
            const char* name = ofile->strtab + insym->st_name;
            outsym->st_name = strtab_off;
            strcpy(&strtab[strtab_off], name);
            strtab_off += strlen(name) + 1;

			if (insym->st_shndx < SHN_LORESERVE && strcmp(name, entry) == 0 && !found_entry) {
				entry_vaddr = ofile->sections[insym->st_shndx].loaded_vaddr + insym->st_value;
				found_entry = true;
			}

            (*sidx)++;
        }
    }

	if (!found_entry) {
		char* esname = NULL;
		for (size_t i = 0; i < order.count; i++) {
			OutSection* osec = &outsecs[i];
			if (osec->sh_type == SHT_PROGBITS) {
				entry_vaddr = osec->out_vaddr;
				esname = osec->name;
				break;
			}
		}
		if (esname)
			printf(COLOR_YELLOW "Linker Warning: Could not find any entry that matches '%s', using base virtual address of '%s' section\n" COLOR_RESET, entry, esname);
		else
			printf(COLOR_YELLOW "Linker Warning: Could not find any entry that matches '%s' or any PROGBITS section, using base virtual address of executable\n" COLOR_RESET, entry);
	}

    OutSection sym_section = {0};
    sym_section.name = ".symtab";
	sym_section.sh_info = local_syms + 1; // First global sym
    sym_section.buffer = (uint8_t*)outsyms;
    sym_section.size = total_symbols * sizeof(Elf32_Sym);
    sym_section.padded_size = sym_section.size;
    sym_section.max_align = 8; // ELF32 alignment for symbols
    sym_section.sh_name_off = shstrtab_off;
    sym_section.sh_type = SHT_SYMTAB;
    sym_section.capacity = total_symbols; // used as total count
    strcpy(&shstrtab[shstrtab_off], ".symtab");
    shstrtab_off += 8;
    file_off = align_up(file_off, sym_section.max_align);
    sym_section.out_offset = file_off;
    file_off += sym_section.padded_size;
    size_t symtab_idx = shstr_index + 1;

    OutSection str_section = {0};
	strtab[0] = '\0';
	strtab[strtab_size-1] = '\0';

    str_section.name = ".strtab";
    str_section.buffer = (uint8_t*)strtab;
    str_section.size = strtab_size;
    str_section.padded_size = strtab_size;
    str_section.max_align = 1;
    str_section.sh_name_off = shstrtab_off;
    str_section.sh_type = SHT_STRTAB;
    strcpy(&shstrtab[shstrtab_off], ".strtab");
    shstrtab_off += 8;
    file_off = align_up(file_off, str_section.max_align);
    str_section.out_offset = file_off;
    file_off += str_section.padded_size;
    size_t strtab_idx = symtab_idx + 1;

	// Program Headers
	phdr_count = 0;
	
	Elf32_Phdr* hdr_phdr = &program_headers[phdr_count++];
	hdr_phdr->p_type = PT_LOAD;
	hdr_phdr->p_offset = 0x0;
	hdr_phdr->p_vaddr = 0x400000;
	hdr_phdr->p_paddr = 0;
	hdr_phdr->p_flags = PF_R;
	hdr_phdr->p_align = PAGE_SIZE;

	for (size_t i = 0; i < order.count; i++) {
		OutSection* osec = &outsecs[i];
		Elf32_Phdr ophdr_R = {0};
		Elf32_Phdr* ophdr = &ophdr_R;

		if (osec->sh_flags & SHF_ALLOC && osec->sh_flags & SHF_EXECINSTR && osec->sh_type == SHT_PROGBITS) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_X | PF_R;
			ophdr->p_align = PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_type == SHT_NOBITS) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = 0;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = 0;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_W | PF_R;
			ophdr->p_align = PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_flags & SHF_WRITE) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_W | PF_R;
			ophdr->p_align = PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_R;
			ophdr->p_align = PAGE_SIZE;
		} else {
			continue;
		}

		bool merged = false;
		for (size_t j = 1; j < phdr_count; j++) {
			Elf32_Phdr* p = &program_headers[j];
			if (p->p_vaddr + p->p_memsz <= ophdr->p_vaddr && p->p_flags == ophdr->p_flags && p->p_type == ophdr->p_type) {
				if (p->p_filesz == 0 || ophdr->p_filesz == 0) {
					// .bss merged if contiguous
					if (p->p_vaddr + p->p_memsz == ophdr->p_vaddr) {
						p->p_memsz += ophdr->p_memsz;
						p->p_align = max(p->p_align, ophdr->p_align);
						merged = true;
					}
				} else if (p->p_filesz + p->p_offset == ophdr->p_offset) {
					p->p_align = max(p->p_align, ophdr->p_align);
					p->p_memsz += ophdr->p_memsz;
					p->p_filesz += ophdr->p_filesz;
					merged = true;
				}
			} 
		}
		
		if (!merged) program_headers[phdr_count++] = ophdr_R;
	}

	// EHdr
    Elf32_Ehdr eh = {0};
    memcpy(eh.e_ident, ELFMAG, SELFMAG);
    eh.e_ident[EI_CLASS] = ELFCLASS32;
    eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_type = ET_EXEC;
    eh.e_machine = (Elf32_Half)machine;
    eh.e_version = EV_CURRENT;
    eh.e_entry = entry_vaddr; // entry point
    eh.e_ehsize = sizeof(Elf32_Ehdr);
    eh.e_shentsize = sizeof(Elf32_Shdr);
    eh.e_shnum = total_sections;
    eh.e_shoff = sizeof(Elf32_Ehdr) + (sizeof(Elf32_Phdr) * phdr_count);
    eh.e_shstrndx = shstr_index;
	eh.e_phentsize = sizeof(Elf32_Phdr);
	eh.e_phnum = phdr_count;
	eh.e_phoff = sizeof(Elf32_Ehdr);

	hdr_phdr->p_filesz = sizeof(Elf32_Ehdr) + (sizeof(Elf32_Phdr) * phdr_count);
	hdr_phdr->p_memsz = align_up(sizeof(Elf32_Ehdr) + (sizeof(Elf32_Phdr) * phdr_count), 0x10);
    
    FILE* f = fopen(outfile, "wb");
    if (!f) {
		perror(COLOR_RED "Linker Error: Failed to open output file!\n" COLOR_RESET);

		free(outsyms);
		free(strtab);
		free(shstrtab);
		free(program_headers);

		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

		free_objfile(objfiles, objfile_count);
		return false;
    }

    fwrite(&eh, sizeof(eh), 1, f);

	fwrite(program_headers, sizeof(Elf32_Phdr), phdr_count, f);
	free(program_headers);

    Elf32_Shdr* shdrs = calloc(total_sections, sizeof(Elf32_Shdr));
    if (!shdrs) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		fclose(f);

		free(outsyms);
		free(strtab);
		free(shstrtab);

		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

		free_objfile(objfiles, objfile_count);
		return false;
    }
	fwrite(shdrs, sizeof(Elf32_Shdr), total_sections, f);

    for (size_t i = 0; i < section_count; i++) {
        fseek(f, outsecs[i].out_offset, SEEK_SET);
        if (outsecs[i].buffer && outsecs[i].size > 0) fwrite(outsecs[i].buffer, 1, outsecs[i].size, f);
        if (outsecs[i].sh_type != SHT_NOBITS && outsecs[i].padded_size > outsecs[i].size) {
            for (size_t j = 0; j < (outsecs[i].padded_size - outsecs[i].size); j++) {
                fwrite("\0", 1, 1, f);
            }
        }
    }

    fseek(f, shstr_section.out_offset, SEEK_SET);
    fwrite(shstr_section.buffer, 1, shstr_section.size, f);
    if (shstr_section.padded_size > shstr_section.size) {
        for (size_t i = 0; i < (shstr_section.padded_size - shstr_section.size); i++) {
            fwrite("\0", 1, 1, f);
        }
    }

    fseek(f, sym_section.out_offset, SEEK_SET);
    fwrite(sym_section.buffer, 1, sym_section.size, f);
    if (sym_section.padded_size > sym_section.size) {
        for (size_t i = 0; i < (sym_section.padded_size - sym_section.size); i++) {
            fwrite("\0", 1, 1, f);
        }
    }

    fseek(f, str_section.out_offset, SEEK_SET);
    fwrite(str_section.buffer, 1, str_section.size, f);
    if (str_section.padded_size > str_section.size) {
        for (size_t i = 0; i < (str_section.padded_size - str_section.size); i++) {
            fwrite("\0", 1, 1, f);
        }
    }

    for (size_t i = 1; i < section_count+1; i++) {
        shdrs[i].sh_name = outsecs[i-1].sh_name_off;
        shdrs[i].sh_type = outsecs[i-1].sh_type;
        shdrs[i].sh_flags = outsecs[i-1].sh_flags;
        shdrs[i].sh_offset = outsecs[i-1].out_offset;
        shdrs[i].sh_addr = outsecs[i-1].out_vaddr;
        shdrs[i].sh_size = outsecs[i-1].padded_size;
        shdrs[i].sh_addralign = outsecs[i-1].max_align;
    }
	
    // .shstrtab header
    shdrs[shstr_index].sh_name = shstr_section.sh_name_off;
    shdrs[shstr_index].sh_type = shstr_section.sh_type;
    shdrs[shstr_index].sh_flags = shstr_section.sh_flags;
    shdrs[shstr_index].sh_offset = shstr_section.out_offset;
    shdrs[shstr_index].sh_addr = shstr_section.out_vaddr;
    shdrs[shstr_index].sh_size = shstr_section.padded_size;
    shdrs[shstr_index].sh_addralign = shstr_section.max_align;

    // .symtab header
    shdrs[symtab_idx].sh_name = sym_section.sh_name_off;
    shdrs[symtab_idx].sh_type = sym_section.sh_type;
    shdrs[symtab_idx].sh_flags = sym_section.sh_flags;
    shdrs[symtab_idx].sh_offset = sym_section.out_offset;
    shdrs[symtab_idx].sh_addr = sym_section.out_vaddr;
    shdrs[symtab_idx].sh_size = sym_section.padded_size;
    shdrs[symtab_idx].sh_addralign = sym_section.max_align;
    shdrs[symtab_idx].sh_link = strtab_idx;
    shdrs[symtab_idx].sh_info = sym_section.sh_info;
    shdrs[symtab_idx].sh_entsize = sizeof(Elf32_Sym);

    // .strtab header
    shdrs[strtab_idx].sh_name = str_section.sh_name_off;
    shdrs[strtab_idx].sh_type = str_section.sh_type;
    shdrs[strtab_idx].sh_flags = str_section.sh_flags;
    shdrs[strtab_idx].sh_offset = str_section.out_offset;
    shdrs[strtab_idx].sh_addr = str_section.out_vaddr;
    shdrs[strtab_idx].sh_size = str_section.padded_size;
    shdrs[strtab_idx].sh_addralign = str_section.max_align;

    fseek(f, eh.e_shoff, SEEK_SET);
    fwrite(shdrs, sizeof(Elf32_Shdr), total_sections, f);

	free(shdrs);
    fclose(f);
	free(outsyms);
	free(strtab);
	free(shstrtab);

	for (size_t i = 0; i < order.count; i++) {
		if (outsecs[i].buffer) free(outsecs[i].buffer);
		if (order.names[i]) free(order.names[i]);
	}
	free(order.names);
	free(outsecs);

	free_objfile(objfiles, objfile_count);
    return true;
}

static bool pac_link_binary(char* entry, char* outfile, char** input_files, size_t input_file_count, LinkerArgs args) {
	if (!input_files || input_file_count == 0 || !outfile) {
        fprintf(stderr, COLOR_RED "Linker Error: No input/output files provided!\n" COLOR_RESET);
        return false;
    }
	if (args.base_vaddr != 0) {
		fprintf(stderr, COLOR_YELLOW "Linker Warning: Using base virtual address as '0' and not '0x%llX' [Reason: Using binary format]\n" COLOR_RESET, (unsigned long long)args.base_vaddr);
		args.base_vaddr = 0;
	}
	if (entry) {
		fprintf(stderr, COLOR_YELLOW "Linker Warning: Using first byte as entry and not '%s' [Reason: Using binary format]\n" COLOR_RESET, entry);
	}
	fprintf(stderr, COLOR_YELLOW "Linker Warning: Binary output is a very raw format. Section order directly affects the output layout, and executable machine code may appear at an unexpected offset. Using binary format without understanding the section layout can produce invalid or unsafe output\n" COLOR_RESET);

	ObjectFile* objfiles = NULL;
    size_t objfile_count = 0;
    SectionOrder order = {0};

    size_t machine;
    if (!create_ofiles(input_files, input_file_count, &objfiles, &objfile_count, &machine, NULL, &order)) return false;

    OutSection* outsecs = calloc(order.count, sizeof(OutSection));
	if (!outsecs) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);

		free_objfile(objfiles, objfile_count);
		return false;
	}

    size_t section_count = order.count;
    size_t vaddr = args.base_vaddr;
    size_t file_off = 0;

    // Precompute all addresses
    if (!precompute_addresses(&order, outsecs, objfiles, objfile_count, &vaddr, &file_off, false)) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        free_objfile(objfiles, objfile_count);
        return false;
	}

	// Resolve Relocations
	for (size_t i = 0; i < objfile_count; i++) {
		ObjectFile* ofile = &objfiles[i];
		if (ofile->rela_count <= 0) continue;
		for (size_t j = 0; j < ofile->rela_count; j++) {
			InRelocation* irel = &ofile->relas[j];
			resolve_relocs(irel, ofile, j);
		}
	}

	// Merge
	merge_outsections(&order, outsecs, objfiles, objfile_count);

	FILE* f = fopen(outfile, "wb");
	if (!f) {
		perror(COLOR_RED "Linker Error: Failed to open output file!\n" COLOR_RESET);

		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

		free_objfile(objfiles, objfile_count);
		return false;
	}

	// Output
	for (size_t i = 0; i < section_count; i++) {
        fseek(f, outsecs[i].out_offset, SEEK_SET);
        if (outsecs[i].buffer && outsecs[i].size > 0) fwrite(outsecs[i].buffer, 1, outsecs[i].size, f);
        if (outsecs[i].sh_type != SHT_NOBITS && outsecs[i].padded_size > outsecs[i].size) {
            for (size_t j = 0; j < (outsecs[i].padded_size - outsecs[i].size); j++) {
                fwrite("\0", 1, 1, f);
            }
        }
    }

	fclose(f);
	for (size_t i = 0; i < order.count; i++) {
		if (outsecs[i].buffer) free(outsecs[i].buffer);
		if (order.names[i]) free(order.names[i]);
	}
	free(order.names);
	free(outsecs);

	free_objfile(objfiles, objfile_count);
	return true;
}

static uint64_t calculate_pe_checksum(uint8_t* buf, size_t sz) {
    if (sz < 64) return 0;

    uint64_t total_sum = 0;
    size_t num_words = sz / 2;
    uint16_t* word_ptr = (uint16_t*)buf;

    for (size_t i = 0; i < num_words; i++) {
        total_sum += word_ptr[i];
        total_sum = (total_sum & 0xFFFF) + (total_sum >> 16);
    }

    if (sz % 2 != 0) {
        total_sum += buf[sz - 1];
        total_sum = (total_sum & 0xFFFF) + (total_sum >> 16);
    }

    total_sum = (total_sum & 0xFFFF) + (total_sum >> 16);
    total_sum = (total_sum & 0xFFFF) + (total_sum >> 16);
    uint32_t final_checksum = (uint32_t)(total_sum & 0xFFFF);

    final_checksum += (uint32_t)sz;
    return final_checksum;
}

static uint16_t elf_machine_to_pe(uint16_t machine, uint8_t elf_class) {
    switch (machine) {
        case EM_NONE: return IMAGE_FILE_MACHINE_UNKNOWN;
        case EM_386: return IMAGE_FILE_MACHINE_I386;
        case EM_X86_64: return IMAGE_FILE_MACHINE_AMD64;
        case EM_ARM: return IMAGE_FILE_MACHINE_ARM;
        case EM_AARCH64: return IMAGE_FILE_MACHINE_ARM64;
        case EM_IA_64: return IMAGE_FILE_MACHINE_IA64;
        case EM_ALPHA: return IMAGE_FILE_MACHINE_ALPHA;
        case EM_PPC: return IMAGE_FILE_MACHINE_POWERPC;
        case EM_PPC64: return IMAGE_FILE_MACHINE_POWERPCFP;
        case EM_M32R: return IMAGE_FILE_MACHINE_M32R;
        case EM_SH: return IMAGE_FILE_MACHINE_SH3;
        case EM_MIPS: return IMAGE_FILE_MACHINE_R3000;

        case EM_RISCV: {
            switch (elf_class) {
                case ELFCLASS32: return IMAGE_FILE_MACHINE_RISCV32;
                case ELFCLASS64: return IMAGE_FILE_MACHINE_RISCV64;
                default: return IMAGE_FILE_MACHINE_UNKNOWN;
            }
		}
        case EM_LOONGARCH: {
            switch (elf_class) {
                case ELFCLASS32: return IMAGE_FILE_MACHINE_LOONGARCH32;
                case ELFCLASS64: return IMAGE_FILE_MACHINE_LOONGARCH64;
                default: return IMAGE_FILE_MACHINE_UNKNOWN;
            }
		}

        default: return IMAGE_FILE_MACHINE_UNKNOWN;
    }
}

static bool pac_link_pe64(char* entry, char* outfile, char** input_files, size_t input_file_count, LinkerArgs args) {
    if (!input_files || input_file_count == 0 || !outfile) {
        fprintf(stderr, COLOR_RED "Linker Error: No input/output files provided!\n" COLOR_RESET);
        return false;
    }

	// DOS Stub
	const uint8_t dos_stub[64] = {
		0x0E, 0x1F, 0xBA, 0x0E, 0x00, 0xB4, 0x09, 0xCD, 0x21, 0xB8, 0x01, 0x4C, 0xCD, 0x21, 0x54, 0x68,
		0x69, 0x73, 0x20, 0x70, 0x72, 0x6F, 0x67, 0x72, 0x61, 0x6D, 0x20, 0x63, 0x61, 0x6E, 0x6E, 0x6F,
		0x74, 0x20, 0x62, 0x65, 0x20, 0x72, 0x75, 0x6E, 0x20, 0x69, 0x6E, 0x20, 0x44, 0x4F, 0x53, 0x20,
		0x6D, 0x6F, 0x64, 0x65, 0x2E, 0x0D, 0x0D, 0x0A, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	};

    ObjectFile* objfiles = NULL;
    size_t objfile_count = 0;
    SectionOrder order = {0};

    size_t machine = 0;
	size_t class = 0;
    if (!create_ofiles(input_files, input_file_count, &objfiles, &objfile_count, &machine, &class, &order)) return false;
	machine = elf_machine_to_pe(machine, class);
    
    size_t total_sections = order.count; // Sections

    OutSection* outsecs = calloc(order.count, sizeof(OutSection));
	if (!outsecs) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);

		free_objfile(objfiles, objfile_count);
		return false;
	}

	size_t size_of_headers = sizeof(DOS_Hdr) + sizeof(dos_stub) + sizeof(PE_Hdr) + sizeof(Optional_Hdr_64) + (total_sections * sizeof(Section_Hdr));

    size_t section_count = order.count;
    size_t image_vaddr_start = align_up(size_of_headers, PAGE_SIZE); // RVA
	size_t vaddr = image_vaddr_start;
    size_t file_off = image_vaddr_start;

    // Compute all addresses (Use Precompute function, but don't recompute as no extra variable in file offset is present)
    if (!precompute_addresses(&order, outsecs, objfiles, objfile_count, &vaddr, &file_off, true)) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        free_objfile(objfiles, objfile_count);
        return false;
	}

	// Resolve Symbols
	if (!resolve_extern_symbols(objfiles, objfile_count)) {
		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        free_objfile(objfiles, objfile_count);
        return false;
	}

	// Pass-2 to fix Section Offsets and Virtual Addresses
	size_of_headers = align_up(size_of_headers, outsecs[0].memalign);
	image_vaddr_start = align_up(size_of_headers, PAGE_SIZE); // RVA

	file_off = image_vaddr_start;
	vaddr = image_vaddr_start;
	fix_outsections_addresses_n_offsets(&order, outsecs, objfiles, objfile_count, &vaddr, &file_off);

	// Resolve Relocations
	for (size_t i = 0; i < objfile_count; i++) {
		ObjectFile* ofile = &objfiles[i];
		if (ofile->rela_count <= 0) continue;
		for (size_t j = 0; j < ofile->rela_count; j++) {
			InRelocation* irel = &ofile->relas[j];
			resolve_relocs(irel, ofile, j);
		}
	}

	// Merge
	merge_outsections(&order, outsecs, objfiles, objfile_count);

	uint32_t entry_vaddr = 0;
	bool found_entry = false;
	
	if (entry == NULL) {
		entry = "_start";
		printf(COLOR_YELLOW "Linker Warning: No Entry Label Specified, Defaulting to '_start'\n" COLOR_RESET);
	}

    for (size_t i = 0; i < objfile_count; i++) {
        ObjectFile* ofile = &objfiles[i];
        for (size_t j = 1; j < ofile->symbol_count; j++) { // First symbol is NULL
			ObjectSymbol* osym = &ofile->symbols[j];
			if (osym->vis == SYM_VIS_EXTERNAL) continue; // Repeated Symbol
            Elf64_Sym* insym = &osym->sym;

			const char* name = ofile->strtab + insym->st_name;

			if (insym->st_shndx < SHN_LORESERVE && strcmp(name, entry) == 0 && !found_entry) {
				entry_vaddr = image_vaddr_start + (uint32_t)insym->st_value;
				found_entry = true;
			}
        }
    }

	if (!found_entry) {
		char* esname = NULL;
		for (size_t i = 0; i < order.count; i++) {
			OutSection* osec = &outsecs[i];
			if (osec->sh_type == SHT_PROGBITS) {
				entry_vaddr = osec->out_vaddr;
				esname = osec->name;
				break;
			}
		}

		if (esname)
			printf(COLOR_YELLOW "Linker Warning: Could not find any entry that matches '%s', using base virtual address of '%s' section\n" COLOR_RESET, entry, esname);
		else
			printf(COLOR_YELLOW "Linker Warning: Could not find any entry that matches '%s' or any PROGBITS section, using base virtual address of executable\n" COLOR_RESET, entry);
	}

	size_t base_of_code = 0;
	size_t code_size = 0;
	size_t data_init_size = 0;
	size_t data_uninit_size = 0;

	for (size_t i = 0; i < total_sections; i++) {
		OutSection* osec = &outsecs[i];

		if (osec->sh_type == SHT_PROGBITS) {
			if (osec->sh_flags & SHF_EXECINSTR) {
				code_size += osec->size;

				if (base_of_code < size_of_headers || (osec->out_vaddr < base_of_code && osec->out_vaddr >= size_of_headers)) {
					base_of_code = osec->out_vaddr;
				}
			} else if (osec->sh_flags & SHF_ALLOC) data_init_size += osec->size;
		} else if (osec->sh_type == SHT_NOBITS) {
			data_uninit_size += osec->size;
		}
	}

	// Headers
	DOS_Hdr dos_hdr = {0};
	memcpy(&dos_hdr.e_magic, DOS_MAGIC, sizeof(dos_hdr.e_magic));
	dos_hdr.e_cblp = sizeof(DOS_Hdr) + sizeof(dos_stub);
	dos_hdr.e_cp = 1;
	dos_hdr.e_crlc = 0; // Image file
	dos_hdr.e_cparhdr = sizeof(DOS_Hdr) / 16; // Paragraph size is 16 bytes
	dos_hdr.e_minalloc = 0;
	dos_hdr.e_maxalloc = 0xFFFF;
	dos_hdr.e_sp = 0xB8;
	dos_hdr.e_lfarlc = sizeof(DOS_Hdr);
	dos_hdr.e_lfanew = sizeof(DOS_Hdr) + sizeof(dos_stub);

	time_t timestamp;
	time(&timestamp);

	PE_Hdr pe_hdr = {0};
	memcpy(&pe_hdr.magic, PE_MAGIC, sizeof(pe_hdr.magic));
	pe_hdr.machine = machine;
	pe_hdr.no_of_sections = total_sections;
	pe_hdr.time_date_stamp = timestamp & 0xFFFFFFFF;
	pe_hdr.ptr_to_symtab = 0; // Image file doesn't include symbols
	pe_hdr.no_of_symbols = 0; // Image file doesn't include symbols
	pe_hdr.size_of_optional_header = sizeof(Optional_Hdr_64);
	pe_hdr.characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE | IMAGE_FILE_RELOCS_STRIPPED;

	Optional_Hdr_64 optional_hdr = {0};
	optional_hdr.magic = Optional_Hdr_32p_Magic;
	optional_hdr.major_linker_version = __PAC_MAJOR_VERSION__;
	optional_hdr.minor_linker_version = __PAC_MINOR_VERSION__;
	optional_hdr.size_of_code = code_size;
	optional_hdr.size_of_init_data = data_init_size;
	optional_hdr.size_of_uninit_data = data_uninit_size;
	optional_hdr.addr_of_entry = entry_vaddr;
	optional_hdr.base_of_code = base_of_code;
	optional_hdr.image_base = args.base_vaddr;
	optional_hdr.section_alignment = PAGE_SIZE;
	optional_hdr.file_alignment = outsecs[0].memalign; // Since all sections have constant alignment (passed param to computation function)
	optional_hdr.major_os_version = 10;
	optional_hdr.minor_os_version = 0;
	optional_hdr.major_image_version = 0;
	optional_hdr.minor_image_version = 0;
	optional_hdr.major_subsys_version = 6;
	optional_hdr.minor_subsys_version = 0;
	optional_hdr.win32_version_val = 0;
	optional_hdr.size_of_headers = size_of_headers;
	optional_hdr.size_of_image = align_up(size_of_headers + outsecs[total_sections-1].out_vaddr + outsecs[total_sections-1].size, optional_hdr.section_alignment);
	optional_hdr.subsys = IMAGE_SUBSYSTEM_WINDOWS_CUI;
	optional_hdr.size_of_stack_reserve = 0x100000; // 1MB
	optional_hdr.size_of_stack_commit = PAGE_SIZE;
	optional_hdr.size_of_heap_reserve = 0x100000; // 1 MB
	optional_hdr.size_of_heap_commit = PAGE_SIZE;
	optional_hdr.loader_flags = 0;
	optional_hdr.no_of_rva_and_sizes = 0;

    FILE* f = fopen(outfile, "wb");
    if (!f) {
		perror(COLOR_RED "Linker Error: Failed to open output file!\n" COLOR_RESET);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        free_objfile(objfiles, objfile_count);
        return false;
    }

    fwrite(&dos_hdr, sizeof(dos_hdr), 1, f);
	fwrite(&dos_stub, sizeof(dos_stub), 1, f);
	fwrite(&pe_hdr, sizeof(pe_hdr), 1, f);
	fwrite(&optional_hdr, sizeof(optional_hdr), 1, f);

    Section_Hdr* shdrs = calloc(total_sections, sizeof(Section_Hdr));
    if (!shdrs) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		fclose(f);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        free_objfile(objfiles, objfile_count);
        return false;
    }
	fwrite(shdrs, sizeof(Section_Hdr), total_sections, f);

    for (size_t i = 0; i < section_count; i++) {
        fseek(f, outsecs[i].out_offset, SEEK_SET);
        if (outsecs[i].buffer && outsecs[i].size > 0) fwrite(outsecs[i].buffer, 1, outsecs[i].size, f);
        if (outsecs[i].sh_type != SHT_NOBITS && outsecs[i].padded_size > outsecs[i].size) {
            for (size_t j = 0; j < (outsecs[i].padded_size - outsecs[i].size); j++) {
                fwrite("\0", 1, 1, f);
            }
        }
    }

    for (size_t i = 0; i < section_count; i++) {
		OutSection* osec = &outsecs[i];
		Section_Hdr* shdr = &shdrs[i];

		size_t oname_len = strlen(osec->name);

		memset(shdr, 0, sizeof(Section_Hdr));
        if (osec->name) memcpy(&shdr->name, (const uint8_t*)osec->name, min(sizeof(shdr->name), oname_len));
		else shdr->name = 0;

        shdr->ptr_to_raw_data = osec->out_offset;
        shdr->virtual_addr = osec->out_vaddr;
        shdr->virtual_size = osec->size;
		shdr->size_of_raw_data = osec->padded_size;
		
		if (osec->sh_flags & SHF_ALLOC && osec->sh_flags & SHF_EXECINSTR && osec->sh_type == SHT_PROGBITS) {
			shdr->characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_type == SHT_NOBITS) {
			shdr->characteristics = IMAGE_SCN_CNT_UNINITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_flags & SHF_WRITE) {
			shdr->characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
		} else if (osec->sh_flags & SHF_ALLOC) {
			shdr->characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
		} else {
			shdr->characteristics = IMAGE_SCN_MEM_DISCARDABLE;
		}
    }

    fseek(f, sizeof(DOS_Hdr) + sizeof(dos_stub) + sizeof(PE_Hdr) + sizeof(Optional_Hdr_64), SEEK_SET);
    fwrite(shdrs, sizeof(Section_Hdr), total_sections, f);

	size_t cursz = ftell(f);
	for (size_t i = cursz; i < size_of_headers; i++) {
		fwrite("\0", 1, 1, f);
	}

	fflush(f);
	
	free(shdrs);
	for (size_t i = 0; i < order.count; i++) {
		if (outsecs[i].buffer) free(outsecs[i].buffer);
		if (order.names[i]) free(order.names[i]);
	}
	free(order.names);
	free(outsecs);

	free_objfile(objfiles, objfile_count);

	fseek(f, 0, SEEK_END);
	size_t sz = ftell(f);
	fseek(f, 0, SEEK_SET);
	
	uint8_t* data = (uint8_t*)malloc(sz);
	if (!data) {
		fclose(f);
		return false;
	}
	fread(data, sz, 1, f);

	optional_hdr.checksum = calculate_pe_checksum(data, sz);
	free(data);

	fseek(f, sizeof(DOS_Hdr) + sizeof(dos_stub) + sizeof(PE_Hdr), SEEK_SET);
	fwrite(&optional_hdr, sizeof(optional_hdr), 1, f);

	fclose(f);
    return true;
}

bool pac_link(char* entry, char* outfile, char** input_files, size_t input_file_count, LinkerArgs args) {
	if (!input_files || input_file_count == 0 || !outfile) {
        fprintf(stderr, COLOR_RED "Linker Error: No input files provided!\n" COLOR_RESET);
        return false;
    }

	bool out = false;
    switch (args.out_format) {
        case ELF64:
            out = pac_link_elf64(entry, outfile, input_files, input_file_count, args);
			break;
		case ELF32:
            out = pac_link_elf32(entry, outfile, input_files, input_file_count, args);
			break;
		case BINARY:
			return pac_link_binary(entry, outfile, input_files, input_file_count, args); // DO NOT MAKE BINARY EXECUTABLE
		case WIN64:
			fprintf(stderr, COLOR_YELLOW "Linker Warning: This output format is not fully working, and is under heavy development. Use wisely!\n" COLOR_RESET);
			out = pac_link_pe64(entry, outfile, input_files, input_file_count, args);
			break;
		case WIN32:
			fprintf(stderr, COLOR_RED "Linker Error: Link Format '%s' is not yet implemented!\n" COLOR_RESET, linker_format_to_str(args.out_format));
            return false;
        default:
            fprintf(stderr, COLOR_RED "Linker Error: Unknown/Unsupported Link Format '%s'\n" COLOR_RESET, linker_format_to_str(args.out_format));
            return false;
    }
	if (!out) return false;

	if (chmod(outfile, S_IRUSR | S_IXUSR | S_IWUSR) != 0) {
		perror(COLOR_YELLOW "Linker Warning: Failed to add EXECUTABLE permission to output binary, skipping EXECUTABLE permission\n" COLOR_RESET);
	}
	return true;
}
