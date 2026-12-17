#include <stdlib.h>
#include <stdio.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <stdint.h>

#include <elf.h>
#include <pecoff.h>

#include <sys/stat.h>

#include <pac-linker.h>
#include <_pac-linker_internal.h>

#include <pac-asm.h>
#include <pac-extra.h>
#include <pac-pvcpu-encoder.h>

const char* _linker_read_file(const char* path, size_t* len) {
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
    return (const char*)buffer;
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

LinkerFormat str_to_linker_format(const char* s) {
    if (!s) return (LinkerFormat)-1;

    if (strcmp(s, "elf64") == 0) return ELF64;
    else if (strcmp(s, "elf32") == 0) return ELF32;
    else if (strcmp(s, "win64") == 0) return WIN64;
    else if (strcmp(s, "win32") == 0) return WIN32;
    else if (strcmp(s, "binary") == 0) return BINARY;

    return (LinkerFormat)-1;
}

void _linker_free_objfile(ObjectFile* objfiles, size_t objfile_count) {
    if (objfile_count < 1 || !objfiles) return;

    for (size_t i = 0; i < objfile_count; i++) {
        ObjectFile* objfile = &objfiles[i];
        if (objfile->data) free((void*)objfile->data);

        if (objfile->section_count < 1) continue;
        if (objfile->sections) free(objfile->sections);
		if (objfile->symbols) free(objfile->symbols);
    }
    free(objfiles);
}

void _linker_resolve_relocs(InRelocation* irel, ObjectFile* ofile, size_t j) {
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
				memcpy((void*)&ofile->data[off], &addr, sizeof(uint16_t));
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
				memcpy((void*)&ofile->data[off], &addr, sizeof(uint32_t));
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
				memcpy((void*)&ofile->data[off], &addr, sizeof(uint64_t));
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
				memcpy((void*)&ofile->data[off], &addr, sizeof(uint16_t));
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
				memcpy((void*)&ofile->data[off], &addr, sizeof(uint32_t));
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
				memcpy((void*)&ofile->data[off], &addr, sizeof(uint64_t));
				break;
			}
			default: {
				printf(COLOR_YELLOW "Linker Warning: Relocation %llu within Reloc Section %llu file '%s' has invalid/unsupported type, skipping\n" COLOR_RESET, (unsigned long long)k, (unsigned long long)j, ofile->name);
				continue;
			}
		}
	}
}

bool _linker_verify_raw_ofile(const char* name, const char* data, size_t size, bool print_error) {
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

bool _linker_create_ofiles(char** input_files, size_t input_file_count, ObjectFile** objfiles, size_t* objfile_count, size_t* machine, size_t* class, SectionOrder* order) {
	if (!input_files || input_file_count < 1 || !objfiles || !objfile_count || !order) return false;
	*objfile_count = 0;

	// Read all files
    for (size_t i = 0; i < input_file_count; i++) {
        size_t flen = 0;
        const char* fdata = _linker_read_file(input_files[i], &flen);
        if (!fdata) {
            perror(COLOR_RED "Linker Error: Unknown IO Error!\n" COLOR_RESET);
			goto cleanup_n_fail;
        }

		if (!_linker_verify_raw_ofile((const char*)input_files[i], fdata, flen, true)) {
			free((void*)fdata);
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
			free((void*)fdata);
            perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);
			goto cleanup_n_fail;
        }
        (*objfile_count)++;
        ObjectFile* ofile = &(*objfiles)[*objfile_count - 1];
        
        memset(ofile, 0, sizeof(ObjectFile));
		ofile->name = (const char*)input_files[i];
        ofile->data = fdata;
		ofile->data_len = flen;

        ofile->section_count = eh->e_shnum;
        ofile->sections = ofile->section_count > 0 ? calloc(ofile->section_count, sizeof(InSection)) : NULL;
		if (!ofile->sections && ofile->section_count > 0) {
			free((void*)fdata);
			perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);
			goto cleanup_n_fail;
		}

        Elf64_Shdr* shstrtab_sec = (Elf64_Shdr*)(fdata + eh->e_shoff + (eh->e_shstrndx * sizeof(Elf64_Shdr)));
        const char* shstrtab = (const char*)((uint8_t*)fdata + shstrtab_sec->sh_offset);
        
        for (size_t j = 0; j < eh->e_shnum; j++) {
            // Resolve Sections
            Elf64_Shdr* sh = (Elf64_Shdr*)(fdata + eh->e_shoff + (j * sizeof(Elf64_Shdr)));
			
            const char* name = (const char*)((uint8_t*)shstrtab + sh->sh_name);

            InSection* sec = &ofile->sections[j];
            sec->name = (char*)name;
            sec->sh = *sh;

            if (sh->sh_flags & SHF_ALLOC && i == 0) {
                // load the order of the first file
                char** nptr_order_names = realloc(order->names, sizeof(char*) * (order->count + 1));
				if (!nptr_order_names) {
					free((void*)fdata);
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
						free((void*)fdata);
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
					free((void*)fdata);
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
		_linker_free_objfile(*objfiles, *objfile_count);
		
		for (size_t i = 0; i < order->count; i++) {
			if (order->names[i]) free(order->names[i]);
		}
		if (order->names) free(order->names);
		order->names = NULL;
		order->count = 0;
		
		return false;
	}
}

bool _linker_precompute_addresses(SectionOrder* order, OutSection* outsecs, ObjectFile* objfiles, size_t objfile_count, size_t* vaddr, size_t* file_off, bool const_outsec_alignment) {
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

void _linker_fix_outsections_addresses_n_offsets(SectionOrder* order, OutSection* outsecs, ObjectFile* objfiles, size_t objfile_count, size_t* vaddr, size_t* file_off) {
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

void _linker_merge_outsections(SectionOrder* order, OutSection* outsecs, ObjectFile* objfiles, size_t objfile_count) {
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

bool _linker_resolve_extern_symbols(ObjectFile* objfiles, size_t objfile_count) {
	if (!objfiles || objfile_count < 1) return false;

	for (size_t i = 0; i < objfile_count; i++) {
		ObjectFile* ofile = &objfiles[i];
		for (size_t j = 1; j < ofile->symbol_count; j++) { // First symbol is NULL
			ObjectSymbol* osym = &ofile->symbols[j];
			Elf64_Sym* sym = &osym->sym;
			const char* name = (const char*)((uint8_t*)ofile->strtab + sym->st_name);

			if (osym->vis == SYM_VIS_EXTERNAL) {
				bool found = false;

				for (size_t k = 0; k < objfile_count; k++) {
					ObjectFile* ext_ofile = &objfiles[k];

					bool found_osym = false;
					for (size_t l = 0; l < ext_ofile->symbol_count; l++) {
						ObjectSymbol* ext_osym = &ext_ofile->symbols[l];
						Elf64_Sym* ext_sym = &ext_osym->sym;
						if (ext_sym->st_name > ext_ofile->data_len) continue;
						
						const char* ext_name = (const char*)(ext_sym->st_name + (uint8_t*)ext_ofile->strtab);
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
    if (!_linker_create_ofiles(input_files, input_file_count, &objfiles, &objfile_count, &machine, NULL, &order)) return false;

    OutSection* outsecs = calloc(order.count, sizeof(OutSection));
	if (!outsecs) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);

		_linker_free_objfile(objfiles, objfile_count);
		return false;
	}

    size_t section_count = order.count;
    size_t vaddr = args.base_vaddr;
    size_t file_off = 0;

    // Precompute all addresses
    if (!_linker_precompute_addresses(&order, outsecs, objfiles, objfile_count, &vaddr, &file_off, false)) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        _linker_free_objfile(objfiles, objfile_count);
        return false;
	}

	// Resolve Relocations
	for (size_t i = 0; i < objfile_count; i++) {
		ObjectFile* ofile = &objfiles[i];
		if (ofile->rela_count <= 0) continue;
		for (size_t j = 0; j < ofile->rela_count; j++) {
			InRelocation* irel = &ofile->relas[j];
			_linker_resolve_relocs(irel, ofile, j);
		}
	}

	// Merge
	_linker_merge_outsections(&order, outsecs, objfiles, objfile_count);

	FILE* f = fopen(outfile, "wb");
	if (!f) {
		perror(COLOR_RED "Linker Error: Failed to open output file!\n" COLOR_RESET);

		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

		_linker_free_objfile(objfiles, objfile_count);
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

	_linker_free_objfile(objfiles, objfile_count);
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
            out = _linker_pac_link_elf64(entry, outfile, input_files, input_file_count, args);
			break;
		case ELF32:
            out = _linker_pac_link_elf32(entry, outfile, input_files, input_file_count, args);
			break;
		case BINARY:
			return pac_link_binary(entry, outfile, input_files, input_file_count, args); // DO NOT MAKE BINARY EXECUTABLE
		case WIN64:
			fprintf(stderr, COLOR_YELLOW "Linker Warning: This output format is not fully working, and is under heavy development. Use wisely!\n" COLOR_RESET);
			out = _linker_pac_link_pe64(entry, outfile, input_files, input_file_count, args);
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
