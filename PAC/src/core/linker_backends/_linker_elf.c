#include <stdlib.h>
#include <stdio.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <stdint.h>

#include <elf.h>

#include <pac-linker.h>
#include <_pac-linker_internal.h>

#include <pac-asm.h>
#include <pac-extra.h>
#include <pac-pvcpu-encoder.h>

typedef struct {
	Elf64_Word nbucket;
	Elf64_Word nchain;
} Elf64_SysV_HashHdr;

typedef struct {
    Elf64_Word nbucket;
    Elf64_Word symoffset;
    Elf64_Word bloom_size;
    Elf64_Word bloom_shift;
} Elf64_GNU_HashHdr;

typedef struct {
	Elf32_Word nbucket;
	Elf32_Word nchain;
} Elf32_SysV_HashHdr;

typedef struct {
    Elf32_Word nbucket;
    Elf32_Word symoffset;
    Elf32_Word bloom_size;
    Elf32_Word bloom_shift;
} Elf32_GNU_HashHdr;

typedef struct {
	bool required; // If false, then the linking process doesn't need dynamic linking AKA no need for shared libraries

    PLTEntry* plt_entries;
    size_t plt_entry_count;

    OutSection* plt;
    OutSection* gotplt;
    OutSection* rela_plt;
} DynamicLinking;

//? It will auto resolve PHDRS if not supplied via argument (phnum must be supplied however). Alongside that it also assumes the validation is done to some extent
static bool vaddr_to_offset_elf64(const char* data, size_t size, Elf64_Phdr* phdrs, size_t phnum, uint64_t vaddr, uint64_t length, uint64_t* offset, Elf64_Phdr* out_load_phdr) {
	if (!data || size < sizeof(Elf64_Ehdr) || phnum < 1 || !offset) return false;

	Elf64_Ehdr e;
	memcpy(&e, data, sizeof(e));

    for (size_t i = 0; i < phnum; i++) {
		Elf64_Phdr p_raw;
		Elf64_Phdr* p = NULL;
        
		if (phdrs) p = &phdrs[i];
		else {
			memcpy(&p_raw, (uint8_t*)data + e.e_phoff + (i*sizeof(Elf64_Phdr)), sizeof(p_raw));
			p = &p_raw;
		}

        if (p->p_type != PT_LOAD) continue;
        if (vaddr < p->p_vaddr) continue;

        uint64_t delta = vaddr - p->p_vaddr;
        if (delta > p->p_filesz) continue;
        if (length > p->p_filesz - delta) continue;
        if (p->p_offset > size) continue;
        if (delta > size - p->p_offset) continue;

        uint64_t result = p->p_offset + delta;
        if (length > size - result) continue;

        *offset = result;
		if (out_load_phdr) *out_load_phdr = *p;

        return true;
    }

    return false;
}

//? It will auto resolve PHDRS if not supplied via argument (phnum must be supplied however). Alongside that it also assumes the validation is done to some extent
static bool vaddr_to_offset_elf32(const char* data, size_t size, Elf32_Phdr* phdrs, size_t phnum, uint64_t vaddr, uint64_t length, uint64_t* offset, Elf32_Phdr* out_load_phdr) {
	if (!data || size < sizeof(Elf32_Ehdr) || phnum < 1 || !offset) return false;

	Elf32_Ehdr e;
	memcpy(&e, data, sizeof(e));

    for (size_t i = 0; i < phnum; i++) {
		Elf32_Phdr p_raw;
		Elf32_Phdr* p = NULL;
        
		if (phdrs) p = &phdrs[i];
		else {
			memcpy(&p_raw, (uint8_t*)data + e.e_phoff + (i*sizeof(Elf32_Phdr)), sizeof(p_raw));
			p = &p_raw;
		}

        if (p->p_type != PT_LOAD) continue;
        if (vaddr < p->p_vaddr) continue;

        uint64_t delta = vaddr - p->p_vaddr;
        if (delta > p->p_filesz) continue;
        if (length > p->p_filesz - delta) continue;
        if (p->p_offset > size) continue;
        if (delta > size - p->p_offset) continue;

        uint64_t result = p->p_offset + delta;
        if (length > size - result) continue;

        *offset = result;
		if (out_load_phdr) *out_load_phdr = *p;

        return true;
    }

    return false;
}

static bool verify_shared_library_elf64(const char* name, const char* data, size_t size, bool print_error) {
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
            break;
        }
    }

	if (!phdr_dynamic_in_load) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains PT_DYNAMIC outside of its respective PT_LOAD header\n" COLOR_RESET, name);
		return false;
	}

	size_t dyn_strsz = 0;
	char* dyn_strtab = NULL;
	size_t dyn_symcount = 0;

	bool found_dyn_syment = false;
	bool found_dyn_hash = false;
	bool found_dyn_symtab = false;
	bool found_dyn_strtab = false;
	bool found_dyn_null = false;

	for (Elf64_Xword i = 0; i < phdr_dynamic.p_filesz/sizeof(Elf64_Dyn); i++) {
		if (found_dyn_null) break;

		Elf64_Dyn d;
		memcpy(&d, (uint8_t*)data + phdr_dynamic.p_offset + (i*sizeof(Elf64_Dyn)), sizeof(d));

		switch (d.d_tag) {
			case DT_SYMENT: {
				if (d.d_un.d_val != sizeof(Elf64_Sym)) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid DT_SYMENT Dynamic Entry! (entry index: %lu)\n" COLOR_RESET, name, i);
					return false;
				}
				found_dyn_syment = true;
				break;
			}

			case DT_STRSZ: {
				if (d.d_un.d_val < 1) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid DT_STRSZ Dynamic Entry! (entry index: %lu)\n" COLOR_RESET, name, i);
					return false;
				}
				dyn_strsz = (size_t)d.d_un.d_val;
				break;
			}

			case DT_HASH: {
				Elf64_Phdr hash_load_phdr = {0};
				uint64_t hoff = UINT64_MAX;
				if (!vaddr_to_offset_elf64(data, size, NULL, ehdr->e_phnum, d.d_un.d_ptr, sizeof(Elf64_SysV_HashHdr), &hoff, &hash_load_phdr) || hoff > size) {
					invalid_hash_entry: {
						if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid DT_HASH Dynamic Entry! (entry index: %lu)\n" COLOR_RESET, name, i);
						return false;
					}
				}

				Elf64_SysV_HashHdr hhdr;
				memcpy(&hhdr, (uint8_t*)data + hoff, sizeof(hhdr));

				if (hhdr.nbucket < 1 || hhdr.nchain < 1) goto invalid_hash_entry;
				if (((uint64_t)hhdr.nbucket + hhdr.nchain) > (SIZE_MAX - sizeof(hhdr)) / sizeof(Elf64_Word)) goto invalid_hash_entry;
				
				int64_t delta = d.d_un.d_ptr - hash_load_phdr.p_vaddr;
				if (delta > (int64_t)hash_load_phdr.p_filesz) goto invalid_hash_entry;
				uint64_t remaining = hash_load_phdr.p_filesz - delta;
				if (remaining < sizeof(Elf64_SysV_HashHdr) + (sizeof(Elf64_Word)*((uint64_t)hhdr.nbucket+hhdr.nchain))) goto invalid_hash_entry;

				Elf64_Word* buckets = (Elf64_Word*)((uint8_t*)data + hoff + sizeof(hhdr));
				Elf64_Word* chains = (Elf64_Word*)((uint8_t*)data + hoff + sizeof(hhdr) + (sizeof(Elf64_Word)*hhdr.nbucket));

				for (uint32_t i = 0; i < hhdr.nbucket; i++) {
					uint32_t steps = 0;
					Elf64_Word sym = buckets[i];

					if (sym >= hhdr.nchain && sym != 0) goto invalid_hash_entry;
					while (sym != STN_UNDEF) {
						if (sym >= hhdr.nchain) goto invalid_hash_entry;
						if (++steps > hhdr.nchain) goto invalid_hash_entry;

						sym = chains[sym];
					}
				}

				found_dyn_hash = true;
				dyn_symcount = hhdr.nchain;
				break;
			}

			case DT_GNU_HASH: {
				if (found_dyn_hash) break; // Some slibs may contain both, so if one is already validated use that... later code will also ensure to use only whatever comes first

				Elf64_Phdr hash_load_phdr = {0};
				uint64_t hoff = UINT64_MAX;
				if (!vaddr_to_offset_elf64(data, size, NULL, ehdr->e_phnum, d.d_un.d_ptr, sizeof(Elf64_GNU_HashHdr), &hoff, &hash_load_phdr) || hoff > size) {
					invalid_gnu_hash_entry: {
						if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid DT_GNU_HASH Dynamic Entry! (entry index: %lu)\n" COLOR_RESET, name, i);
						return false;
					}
				}

				Elf64_GNU_HashHdr hhdr;
				memcpy(&hhdr, (uint8_t*)data + hoff, sizeof(hhdr));

				if (hhdr.nbucket < 1 || hhdr.bloom_size < 1 || hhdr.bloom_shift >= (sizeof(Elf64_Word)*8) || (hhdr.bloom_size & (hhdr.bloom_size - 1)) != 0) goto invalid_gnu_hash_entry;
				
				int64_t delta = d.d_un.d_ptr - hash_load_phdr.p_vaddr;
				if (delta > (int64_t)hash_load_phdr.p_filesz) goto invalid_gnu_hash_entry;
				uint64_t remaining = hash_load_phdr.p_filesz - delta;
				uint64_t tsz = sizeof(Elf64_GNU_HashHdr) + ((uint64_t)hhdr.bloom_size*sizeof(Elf64_Xword)) + ((uint64_t)hhdr.nbucket*sizeof(Elf64_Word));
				if (remaining < tsz) goto invalid_gnu_hash_entry;

				uint64_t chains_offset = hoff + tsz;
    			uint64_t chains_remaining = remaining - tsz;
    			uint64_t chain_count = chains_remaining / sizeof(Elf64_Word);

				Elf64_Word* buckets = (Elf64_Word*)((uint8_t*)data + hoff + sizeof(hhdr) + ((uint64_t)hhdr.bloom_size*sizeof(Elf64_Xword)));
				Elf64_Word* chains = (Elf64_Word*)((uint8_t*)data + chains_offset);

				uint64_t max_symbol = hhdr.symoffset;
				for (uint32_t i = 0; i < hhdr.nbucket; i++) {
					Elf64_Word sym = buckets[i];
					if (sym == STN_UNDEF) continue;
					if (sym < hhdr.symoffset) goto invalid_gnu_hash_entry;

					uint64_t chain_index = (uint64_t)sym - hhdr.symoffset;
					if (chain_index >= chain_count) goto invalid_gnu_hash_entry;

					for (;;) {
						if (chain_index >= chain_count) goto invalid_gnu_hash_entry;
						Elf64_Word chain = chains[chain_index];

						if ((uint64_t)sym > max_symbol) max_symbol = sym;

						if (chain & 1) break;
						if (sym == UINT32_MAX) goto invalid_gnu_hash_entry;

						sym++;
						chain_index++;
					}
				}

				found_dyn_hash = true;
				dyn_symcount = max_symbol + 1;
				break;
			}
		
			case DT_NULL: {
				found_dyn_null = true;
				break;
			}

			default: break;
		}
	}
	if (!found_dyn_syment || !found_dyn_hash || !found_dyn_null || dyn_strsz < 1 || dyn_symcount < 1) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' either doesn't contain required Dynamic Entries or doesn't contain any symbols!\n" COLOR_RESET, name);
		return false;
	}

	for (Elf64_Xword i = 0; i < phdr_dynamic.p_filesz/sizeof(Elf64_Dyn); i++) {
		Elf64_Dyn d;
		memcpy(&d, (uint8_t*)data + phdr_dynamic.p_offset + (i*sizeof(Elf64_Dyn)), sizeof(d));

		if (d.d_tag != DT_STRTAB) continue;

		uint64_t off = 0;
		if (!vaddr_to_offset_elf64(data, size, NULL, ehdr->e_phnum, d.d_un.d_ptr, dyn_strsz, &off, NULL) || off < 1) {
			if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid DT_STRTAB Dynamic Entry! (entry index: %lu)\n" COLOR_RESET, name, i);
			return false;
		}

		dyn_strtab = (char*)((uint8_t*)data + off);
		found_dyn_strtab = true;
		break;
	}

	if (!found_dyn_strtab || !dyn_strtab) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' doesn't contain required String Table Dynamic Entry!\n" COLOR_RESET, name);
		return false;
	}

	for (Elf64_Xword i = 0; i < phdr_dynamic.p_filesz/sizeof(Elf64_Dyn); i++) {
		Elf64_Dyn d;
		memcpy(&d, (uint8_t*)data + phdr_dynamic.p_offset + (i*sizeof(Elf64_Dyn)), sizeof(d));

		switch (d.d_tag) {
			case DT_SYMTAB: {
				uint64_t off = 0;
				if (!vaddr_to_offset_elf64(data, size, NULL, ehdr->e_phnum, d.d_un.d_ptr, dyn_symcount*sizeof(Elf64_Sym), &off, NULL) || off < 1) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid DT_SYMTAB Dynamic Entry! (entry index: %lu)\n" COLOR_RESET, name, i);
					return false;
				}

				for (size_t sidx = 0; sidx < dyn_symcount; sidx++) {
					Elf64_Sym s;
					memcpy(&s, (uint8_t*)data + off + (sidx*sizeof(Elf64_Sym)), sizeof(s));

					switch (s.st_shndx) {
						case SHN_UNDEF: break;
						case SHN_ABS: break;
						case SHN_COMMON: break;
						default: {
							if (s.st_shndx < SHN_LORESERVE) break;
							sym_error: {
								if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' contains invalid Symbol Entry! (symbol index: %lu)\n" COLOR_RESET, name, sidx);
								return false;
							}
						}
					}

					switch (ELF64_ST_TYPE(s.st_info)) {
						case STT_NOTYPE:
						case STT_OBJECT:
						case STT_FUNC:
						case STT_SECTION:
						case STT_FILE:
						case STT_COMMON:
						case STT_TLS:
						case STT_GNU_IFUNC: break;
		
						default: goto sym_error;
					}

					if (s.st_name >= dyn_strsz) goto sym_error;
    				size_t remaining = dyn_strsz - s.st_name;
					if (!memchr(dyn_strtab + s.st_name, '\0', remaining)) goto sym_error;
				}

				found_dyn_symtab = true;
				break;
			}

			default: break;
		}
	}

	if (!found_dyn_symtab) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF64 Shared Library '%s' doesn't contain required Symbol Table Dynamic Entry!\n" COLOR_RESET, name);
		return false;
	}

	return true;
}

__attribute__((unused))
static bool verify_shared_library_elf32(const char* name, const char* data, size_t size, bool print_error) {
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

	size_t dyn_strsz = 0;
	char* dyn_strtab = NULL;
	size_t dyn_symcount = 0;

	bool found_dyn_syment = false;
	bool found_dyn_hash = false;
	bool found_dyn_symtab = false;
	bool found_dyn_strtab = false;
	bool found_dyn_null = false;

	for (Elf32_Xword i = 0; i < phdr_dynamic.p_filesz/sizeof(Elf32_Dyn); i++) {
		if (found_dyn_null) break;

		Elf32_Dyn d;
		memcpy(&d, (uint8_t*)data + phdr_dynamic.p_offset + (i*sizeof(Elf32_Dyn)), sizeof(d));

		switch (d.d_tag) {
			case DT_SYMENT: {
				if (d.d_un.d_val != sizeof(Elf32_Sym)) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains invalid DT_SYMENT Dynamic Entry! (entry index: %lu)\n" COLOR_RESET, name, i);
					return false;
				}
				found_dyn_syment = true;
				break;
			}

			case DT_STRSZ: {
				if (d.d_un.d_val < 1) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains invalid DT_STRSZ Dynamic Entry! (entry index: %lu)\n" COLOR_RESET, name, i);
					return false;
				}
				dyn_strsz = (size_t)d.d_un.d_val;
				break;
			}

			case DT_HASH: {
				Elf32_Phdr hash_load_phdr = {0};
				uint64_t hoff = UINT64_MAX;
				if (!vaddr_to_offset_elf32(data, size, NULL, ehdr->e_phnum, d.d_un.d_ptr, sizeof(Elf32_SysV_HashHdr), &hoff, &hash_load_phdr) || hoff > size) {
					invalid_hash_entry: {
						if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains invalid DT_HASH Dynamic Entry! (entry index: %lu)\n" COLOR_RESET, name, i);
						return false;
					}
				}

				Elf32_SysV_HashHdr hhdr;
				memcpy(&hhdr, (uint8_t*)data + hoff, sizeof(hhdr));

				if (hhdr.nbucket < 1 || hhdr.nchain < 1) goto invalid_hash_entry;
				if (((uint64_t)hhdr.nbucket + hhdr.nchain) > (SIZE_MAX - sizeof(hhdr)) / sizeof(Elf32_Word)) goto invalid_hash_entry;
				
				int64_t delta = d.d_un.d_ptr - hash_load_phdr.p_vaddr;
				if (delta > (int64_t)hash_load_phdr.p_filesz) goto invalid_hash_entry;
				uint64_t remaining = hash_load_phdr.p_filesz - delta;
				if (remaining < sizeof(Elf32_SysV_HashHdr) + (sizeof(Elf32_Word)*((uint64_t)hhdr.nbucket+hhdr.nchain))) goto invalid_hash_entry;

				Elf32_Word* buckets = (Elf32_Word*)((uint8_t*)data + hoff + sizeof(hhdr));
				Elf32_Word* chains = (Elf32_Word*)((uint8_t*)data + hoff + sizeof(hhdr) + (sizeof(Elf32_Word)*hhdr.nbucket));

				for (uint32_t i = 0; i < hhdr.nbucket; i++) {
					uint32_t steps = 0;
					Elf32_Word sym = buckets[i];

					if (sym >= hhdr.nchain && sym != 0) goto invalid_hash_entry;
					while (sym != STN_UNDEF) {
						if (sym >= hhdr.nchain) goto invalid_hash_entry;
						if (++steps > hhdr.nchain) goto invalid_hash_entry;

						sym = chains[sym];
					}
				}

				found_dyn_hash = true;
				dyn_symcount = hhdr.nchain;
				break;
			}

			case DT_GNU_HASH: {
				if (found_dyn_hash) break; // Some slibs may contain both, so if one is already validated use that... later code will also ensure to use only whatever comes first

				Elf32_Phdr hash_load_phdr = {0};
				uint64_t hoff = UINT64_MAX;
				if (!vaddr_to_offset_elf32(data, size, NULL, ehdr->e_phnum, d.d_un.d_ptr, sizeof(Elf32_GNU_HashHdr), &hoff, &hash_load_phdr) || hoff > size) {
					invalid_gnu_hash_entry: {
						if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains invalid DT_GNU_HASH Dynamic Entry! (entry index: %lu)\n" COLOR_RESET, name, i);
						return false;
					}
				}

				Elf32_GNU_HashHdr hhdr;
				memcpy(&hhdr, (uint8_t*)data + hoff, sizeof(hhdr));

				if (hhdr.nbucket < 1 || hhdr.bloom_size < 1 || hhdr.bloom_shift >= (sizeof(Elf32_Word)*8) || (hhdr.bloom_size & (hhdr.bloom_size - 1)) != 0) goto invalid_gnu_hash_entry;
				
				int64_t delta = d.d_un.d_ptr - hash_load_phdr.p_vaddr;
				if (delta > (int64_t)hash_load_phdr.p_filesz) goto invalid_gnu_hash_entry;
				uint64_t remaining = hash_load_phdr.p_filesz - delta;
				uint64_t tsz = sizeof(Elf32_GNU_HashHdr) + ((uint64_t)hhdr.bloom_size*sizeof(Elf32_Word)) + ((uint64_t)hhdr.nbucket*sizeof(Elf32_Word));
				if (remaining < tsz) goto invalid_gnu_hash_entry;

				uint64_t chains_offset = hoff + tsz;
    			uint64_t chains_remaining = remaining - tsz;
    			uint64_t chain_count = chains_remaining / sizeof(Elf32_Word);

				Elf32_Word* buckets = (Elf32_Word*)((uint8_t*)data + hoff + sizeof(hhdr) + ((uint64_t)hhdr.bloom_size*sizeof(Elf32_Word)));
				Elf32_Word* chains = (Elf32_Word*)((uint8_t*)data + chains_offset);

				uint64_t max_symbol = hhdr.symoffset;
    			uint64_t total_steps = 0;
				for (uint32_t i = 0; i < hhdr.nbucket; i++) {
					Elf32_Word sym = buckets[i];
					if (sym == STN_UNDEF) continue;
					if (sym < hhdr.symoffset) goto invalid_gnu_hash_entry;

					uint64_t chain_index = (uint64_t)sym - hhdr.symoffset;
					if (chain_index >= chain_count) goto invalid_gnu_hash_entry;

					for (;;) {
						if (chain_index >= chain_count) goto invalid_gnu_hash_entry;
						Elf32_Word chain = chains[chain_index];

						if ((uint64_t)sym > max_symbol) max_symbol = sym;
						if (++total_steps > chain_count) goto invalid_gnu_hash_entry;

						if (chain & 1) break;
						if (sym == UINT32_MAX) goto invalid_gnu_hash_entry;

						sym++;
						chain_index++;
					}
				}

				found_dyn_hash = true;
				dyn_symcount = max_symbol + 1;
				break;
			}
		
			case DT_NULL: {
				found_dyn_null = true;
				break;
			}

			default: break;
		}
	}
	if (!found_dyn_syment || !found_dyn_hash || !found_dyn_null || dyn_strsz < 1 || dyn_symcount < 1) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' either doesn't contain required Dynamic Entries or doesn't contain any symbols!\n" COLOR_RESET, name);
		return false;
	}

	for (Elf32_Xword i = 0; i < phdr_dynamic.p_filesz/sizeof(Elf32_Dyn); i++) {
		Elf32_Dyn d;
		memcpy(&d, (uint8_t*)data + phdr_dynamic.p_offset + (i*sizeof(Elf32_Dyn)), sizeof(d));

		if (d.d_tag != DT_STRTAB) continue;

		uint64_t off = 0;
		if (!vaddr_to_offset_elf32(data, size, NULL, ehdr->e_phnum, d.d_un.d_ptr, dyn_strsz, &off, NULL) || off < 1) {
			if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains invalid DT_STRTAB Dynamic Entry! (entry index: %lu)\n" COLOR_RESET, name, i);
			return false;
		}

		dyn_strtab = (char*)((uint8_t*)data + off);
		found_dyn_strtab = true;
		break;
	}

	if (!found_dyn_strtab || !dyn_strtab) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' doesn't contain required String Table Dynamic Entry!\n" COLOR_RESET, name);
		return false;
	}

	for (Elf32_Xword i = 0; i < phdr_dynamic.p_filesz/sizeof(Elf32_Dyn); i++) {
		Elf32_Dyn d;
		memcpy(&d, (uint8_t*)data + phdr_dynamic.p_offset + (i*sizeof(Elf32_Dyn)), sizeof(d));

		switch (d.d_tag) {
			case DT_SYMTAB: {
				uint64_t off = 0;
				if (!vaddr_to_offset_elf32(data, size, NULL, ehdr->e_phnum, d.d_un.d_ptr, dyn_symcount*sizeof(Elf32_Sym), &off, NULL) || off < 1) {
					if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains invalid DT_SYMTAB Dynamic Entry! (entry index: %lu)\n" COLOR_RESET, name, i);
					return false;
				}

				for (size_t sidx = 0; sidx < dyn_symcount; sidx++) {
					Elf32_Sym s;
					memcpy(&s, (uint8_t*)data + off + (sidx*sizeof(Elf32_Sym)), sizeof(s));

					switch (s.st_shndx) {
						case SHN_UNDEF: break;
						case SHN_ABS: break;
						case SHN_COMMON: break;
						default: {
							if (s.st_shndx < SHN_LORESERVE) break;
							sym_error: {
								if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' contains invalid Symbol Entry! (symbol index: %lu)\n" COLOR_RESET, name, sidx);
								return false;
							}
						}
					}

					switch (ELF32_ST_TYPE(s.st_info)) {
						case STT_NOTYPE:
						case STT_OBJECT:
						case STT_FUNC:
						case STT_SECTION:
						case STT_FILE:
						case STT_COMMON:
						case STT_TLS:
						case STT_GNU_IFUNC: break;
		
						default: goto sym_error;
					}

					if (s.st_name >= dyn_strsz) goto sym_error;
    				size_t remaining = dyn_strsz - s.st_name;
					if (!memchr(dyn_strtab + s.st_name, '\0', remaining)) goto sym_error;
				}

				found_dyn_symtab = true;
				break;
			}

			default: break;
		}
	}

	if (!found_dyn_symtab) {
		if (print_error) fprintf(stderr, COLOR_RED "Linker Error: ELF32 Shared Library '%s' doesn't contain required Symbol Table Dynamic Entry!\n" COLOR_RESET, name);
		return false;
	}

	return true;
}

static bool create_slibs_elf64(char** libs, size_t lib_count, SharedLibrary** sharedlibs, size_t* sharedlibs_count) {
	if (!libs || lib_count < 1 || !sharedlibs || !sharedlibs_count) return false;
	*sharedlibs_count = 0;

	for (size_t i = 0; i < lib_count; i++) {
		size_t flen = 0;
        const char* fdata = _linker_read_file(libs[i], &flen);
        if (!fdata) {
            perror(COLOR_RED "Linker Error: Unknown IO Error!\n" COLOR_RESET);
			goto cleanup_n_fail;
        }

		if (!verify_shared_library_elf64((const char*)libs[i], fdata, flen, true)) {
			free((void*)fdata);
			goto cleanup_n_fail;
		}

		Elf64_Ehdr* eh = (Elf64_Ehdr*)(fdata);

		*sharedlibs = realloc(*sharedlibs, (*sharedlibs_count + 1) * sizeof(SharedLibrary));
        if (!*sharedlibs) {
			free((void*)fdata);
            perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);
			goto cleanup_n_fail;
        }

        (*sharedlibs_count)++;
        SharedLibrary* slib = &(*sharedlibs)[*sharedlibs_count - 1];
        
        memset(slib, 0, sizeof(SharedLibrary));
		slib->name = (const char*)libs[i];
        slib->data = fdata;
		slib->data_len = flen;

		uint8_t* dyn = NULL;
		size_t dyncount = 0;

		for (size_t i = 0; i < eh->e_phnum; i++) {
			Elf64_Phdr p;
			memcpy(&p, ((uint8_t*)fdata + eh->e_phoff) + (i * sizeof(Elf64_Phdr)), sizeof(p));
			if (p.p_type != PT_DYNAMIC) continue;

			dyn = (uint8_t*)fdata + p.p_offset;
			dyncount = p.p_filesz / sizeof(Elf64_Dyn);
			break;
		}

		uint64_t dynstr_sz = 0;
		uint64_t dynsym_count = 0;

		for (size_t i = 0; i < dyncount; i++) {
			Elf64_Dyn d;
			memcpy(&d, dyn + (i*sizeof(Elf64_Dyn)), sizeof(d));

			switch (d.d_tag) {
				case DT_STRSZ: dynstr_sz = d.d_un.d_val; break;
				case DT_HASH: {
					uint64_t off = 0;
					(void)vaddr_to_offset_elf64(fdata, flen, NULL, eh->e_phnum, d.d_un.d_ptr, sizeof(Elf64_SysV_HashHdr), &off, NULL); // Validation already takes care of this

					Elf64_SysV_HashHdr hhdr;
					memcpy(&hhdr, (uint8_t*)fdata + off, sizeof(hhdr));

					dynsym_count = hhdr.nchain;
					break;
				}
				case DT_GNU_HASH: {
					if (dynsym_count > 0) break;

					Elf64_Phdr hash_load_phdr = {0};
					uint64_t hoff = 0;
					(void)vaddr_to_offset_elf64(fdata, flen, NULL, eh->e_phnum, d.d_un.d_ptr, sizeof(Elf64_GNU_HashHdr), &hoff, &hash_load_phdr);

					Elf64_GNU_HashHdr hhdr;
					memcpy(&hhdr, (uint8_t*)fdata + hoff, sizeof(hhdr));

					uint64_t tsz = sizeof(Elf64_GNU_HashHdr) + ((uint64_t)hhdr.bloom_size*sizeof(Elf64_Xword)) + ((uint64_t)hhdr.nbucket*sizeof(Elf64_Word));					
					uint64_t chains_offset = hoff + tsz;

					Elf64_Word* buckets = (Elf64_Word*)((uint8_t*)fdata + hoff + sizeof(hhdr) + ((uint64_t)hhdr.bloom_size*sizeof(Elf64_Xword)));
					Elf64_Word* chains = (Elf64_Word*)((uint8_t*)fdata + chains_offset);

					uint64_t max_symbol = hhdr.symoffset;
					for (uint32_t i = 0; i < hhdr.nbucket; i++) {
						Elf64_Word sym = buckets[i];
						if (sym == STN_UNDEF) continue;
						uint64_t chain_index = (uint64_t)sym - hhdr.symoffset;

						for (;;) {
							Elf64_Word chain = chains[chain_index];
							if ((uint64_t)sym > max_symbol) max_symbol = sym;
							if (chain & 1) break;

							sym++;
							chain_index++;
						}
					}

					dynsym_count = max_symbol + 1;
					break;
				}

				default: break;
			}
		}

		Elf64_Sym* dynsym = NULL;
		for (size_t i = 0; i < dyncount; i++) {
			Elf64_Dyn d;
			memcpy(&d, dyn + (i*sizeof(Elf64_Dyn)), sizeof(d));

			switch (d.d_tag) {
				case DT_STRTAB: {
					uint64_t off = 0;
					(void)vaddr_to_offset_elf64(fdata, flen, NULL, eh->e_phnum, d.d_un.d_ptr, dynstr_sz, &off, NULL);

					slib->dynstr = (const char*)((uint8_t*)fdata + off);
					break;
				}
				case DT_SYMTAB: {
					uint64_t off = 0;
					(void)vaddr_to_offset_elf64(fdata, flen, NULL, eh->e_phnum, d.d_un.d_ptr, dynsym_count*sizeof(Elf64_Sym), &off, NULL);

					dynsym = (Elf64_Sym*)((uint8_t*)fdata + off);
					break;
				}

				default: break;
			}
		}

		slib->symbols = (SharedSymbol*)calloc(dynsym_count, sizeof(SharedSymbol));
		if (!slib->symbols) {
			free((void*)fdata);
			perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);
			goto cleanup_n_fail;
		}

		for (size_t sidx = 0; sidx < dynsym_count; sidx++) {
			SharedSymbol* s = &slib->symbols[sidx];
			s->sym = dynsym[sidx];

			if (s->sym.st_shndx == SHN_UNDEF) continue;

			uint8_t bind = ELF64_ST_BIND(s->sym.st_info);
    		uint8_t visibility = ELF64_ST_VISIBILITY(s->sym.st_other);

			if (bind != STB_GLOBAL && bind != STB_WEAK && bind != STB_GNU_UNIQUE) continue;
			if (visibility != STV_DEFAULT && visibility != STV_PROTECTED) continue;
			
			s->name = slib->dynstr + s->sym.st_name;
			slib->symbol_count++;
		}
	}

	return true;
	cleanup_n_fail: {
		return false;
	}
}

/*
static bool generate_plt_ir(enum Architecture arch, IRInstruction* out, size_t max_ir_count) {
	if (!out || max_ir_count < 1) return false;

	const char* reg = NULL;
	switch (arch) {
		case x86_64: reg = "rax"; break;
		case x86: reg = "eax"; break;
		case ARM32: reg = "r0"; break;
		case ARM64: reg = "x0"; break;
		case PVCPU: reg = "g0"; break;
		default: return false;
	}
	if (!reg) return false;
}
*/

bool _linker_get_shared_symbol(SharedLibrary* libs, size_t lib_count, const char* name, SharedSymbol* out) {
	if (!out || !libs || lib_count < 1 || !name) return false;

	for (size_t i = 0; i < lib_count; i++) {
		SharedLibrary* slib = &libs[i];
		if (!slib->symbols) continue;

		for (size_t sidx = 0; sidx < slib->symbol_count; sidx++) {
			SharedSymbol sym = slib->symbols[sidx];
			if (!sym.name) continue;

			if (strcmp(sym.name, name) == 0) {
				*out = sym;
				return true;
			}
		}
	}

	return false;
}

bool _linker_pac_link_elf64(char* entry, char* outfile, char** input_files, size_t input_file_count, LinkerArgs args) {
    if (!input_files || input_file_count == 0 || !outfile) {
        fprintf(stderr, COLOR_RED "Linker Error: No input/output files provided!\n" COLOR_RESET);
        return false;
    }

    ObjectFile* objfiles = NULL;
    size_t objfile_count = 0;
    SectionOrder order = {0};

    size_t machine;
    if (!_linker_create_ofiles(input_files, input_file_count, &objfiles, &objfile_count, &machine, NULL, &order)) return false;

	// Create Dynamic Linking Requirements
	DynamicLinking dlink_ctx = {0};
	dlink_ctx.required = args.libs_to_link && args.libs_to_link_count > 0;

	SharedLibrary* slibs = NULL;
	size_t slib_count = 0;
	if (dlink_ctx.required) {
		if (!create_slibs_elf64(args.libs_to_link, args.libs_to_link_count, &slibs, &slib_count)) {
			for (size_t i = 0; i < order.count; i++) {
				if (order.names[i]) free(order.names[i]);
			}
			free(order.names);

			_linker_free_objfile(objfiles, objfile_count);
			return false;
		}
	}
    
    size_t total_sections = order.count + 4; // Sections + NULL, SHSTRTAB, SYMTAB, STRTAB

    OutSection* outsecs = calloc(order.count, sizeof(OutSection));
	if (!outsecs) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		if (slibs) free(slibs);

		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);

		_linker_free_objfile(objfiles, objfile_count);
		return false;
	}

    size_t section_count = order.count;
    size_t vaddr = args.base_vaddr + _LINKER_PAGE_SIZE;
    size_t file_off = sizeof(Elf64_Ehdr) + (total_sections * sizeof(Elf64_Shdr));

    // Precompute all addresses
    if (!_linker_precompute_addresses(&order, outsecs, objfiles, objfile_count, &vaddr, &file_off, false)) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		if (slibs) free(slibs);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        _linker_free_objfile(objfiles, objfile_count);
        return false;
	}

	// Resolve Symbols
	if (!_linker_resolve_extern_symbols(objfiles, objfile_count)) {
		if (slibs) free(slibs);

		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        _linker_free_objfile(objfiles, objfile_count);
        return false;
	}

	// Precompute PHdrs Count and Recompute Memory Alignment
	size_t phdr_count = 1;
	Elf64_Phdr* program_headers = calloc(order.count+1, sizeof(Elf64_Phdr)); // +1 For headers
	if (!program_headers) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		if (slibs) free(slibs);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        _linker_free_objfile(objfiles, objfile_count);
        return false;
	}

	bool page_align_next = true;
	for (size_t i = 0; i < order.count; i++) { // Broken PHdrs used only for the sole purpose of precomputation, its overwritten later with proper phdrs
		OutSection* osec = &outsecs[i];
		Elf64_Phdr ophdr_R = {0};
		Elf64_Phdr* ophdr = &ophdr_R;

		if (page_align_next) {
			osec->memalign = align_up(osec->max_align, _LINKER_PAGE_SIZE);
			page_align_next = false;
		}

		if (osec->sh_flags & SHF_ALLOC && osec->sh_flags & SHF_EXECINSTR && osec->sh_type == SHT_PROGBITS) {
			// Force Current Page Alignment
			osec->memalign = align_up(osec->max_align, _LINKER_PAGE_SIZE);
			
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_X | PF_R;
			ophdr->p_align = _LINKER_PAGE_SIZE;

			page_align_next = true;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_type == SHT_NOBITS) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = 0;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = 0;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_W | PF_R;
			ophdr->p_align = _LINKER_PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_flags & SHF_WRITE) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_W | PF_R;
			ophdr->p_align = _LINKER_PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_R;
			ophdr->p_align = _LINKER_PAGE_SIZE;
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
	vaddr = args.base_vaddr + _LINKER_PAGE_SIZE;
	_linker_fix_outsections_addresses_n_offsets(&order, outsecs, objfiles, objfile_count, &vaddr, &file_off);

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

    size_t shstrtab_size = 1;
    for (size_t i = 0; i < section_count; i++) {
        shstrtab_size += strlen(outsecs[i].name) + 1;
    }
    shstrtab_size += 10 + 8 + 8; // .shstrtab, .symtab, .strtab
    char* shstrtab = malloc(shstrtab_size);
    if (!shstrtab) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		free(program_headers);
		if (slibs) free(slibs);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        _linker_free_objfile(objfiles, objfile_count);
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
		if (slibs) free(slibs);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        _linker_free_objfile(objfiles, objfile_count);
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
		if (slibs) free(slibs);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        _linker_free_objfile(objfiles, objfile_count);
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
	hdr_phdr->p_align = _LINKER_PAGE_SIZE;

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
			ophdr->p_align = _LINKER_PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_type == SHT_NOBITS) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = 0;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = 0;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_W | PF_R;
			ophdr->p_align = _LINKER_PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_flags & SHF_WRITE) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_W | PF_R;
			ophdr->p_align = _LINKER_PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_R;
			ophdr->p_align = _LINKER_PAGE_SIZE;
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
		if (slibs) free(slibs);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        _linker_free_objfile(objfiles, objfile_count);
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
		if (slibs) free(slibs);

        for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        _linker_free_objfile(objfiles, objfile_count);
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
	if (slibs) free(slibs);

	for (size_t i = 0; i < order.count; i++) {
		if (outsecs[i].buffer) free(outsecs[i].buffer);
		if (order.names[i]) free(order.names[i]);
	}
	free(order.names);
	free(outsecs);

	_linker_free_objfile(objfiles, objfile_count);
    return true;
}

bool _linker_pac_link_elf32(char* entry, char* outfile, char** input_files, size_t input_file_count, LinkerArgs args) {
    if (!input_files || input_file_count == 0 || !outfile) {
        fprintf(stderr, COLOR_RED "Linker Error: No input/output files provided!\n" COLOR_RESET);
        return false;
    }

    ObjectFile* objfiles = NULL;
    size_t objfile_count = 0;
    SectionOrder order = {0};

    size_t machine;
    if (!_linker_create_ofiles(input_files, input_file_count, &objfiles, &objfile_count, &machine, NULL, &order)) return false;
    
    size_t total_sections = order.count + 4; // Sections + NULL, SHSTRTAB, SYMTAB, STRTAB

    OutSection* outsecs = calloc(order.count, sizeof(OutSection));
	if (!outsecs) {
		perror(COLOR_RED "Linker Error: Memory Allocation Failed!\n" COLOR_RESET);

		for (size_t i = 0; i < order.count; i++) {
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);

		_linker_free_objfile(objfiles, objfile_count);
		return false;
	}

    size_t section_count = order.count;
    size_t vaddr = args.base_vaddr + _LINKER_PAGE_SIZE;
    size_t file_off = sizeof(Elf64_Ehdr) + (total_sections * sizeof(Elf64_Shdr));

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
	}

	// Resolve Symbols
	if (!_linker_resolve_extern_symbols(objfiles, objfile_count)) {
		for (size_t i = 0; i < order.count; i++) {
			if (outsecs[i].buffer) free(outsecs[i].buffer);
			if (order.names[i]) free(order.names[i]);
		}
        free(order.names);
		free(outsecs);

        _linker_free_objfile(objfiles, objfile_count);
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

		_linker_free_objfile(objfiles, objfile_count);
	}

	bool page_align_next = true;
	for (size_t i = 0; i < order.count; i++) { // Broken PHdrs used only for the sole purpose of precomputation, its overwritten later with proper phdrs
		OutSection* osec = &outsecs[i];
		Elf32_Phdr ophdr_R = {0};
		Elf32_Phdr* ophdr = &ophdr_R;

		if (page_align_next) {
			osec->memalign = align_up(osec->max_align, _LINKER_PAGE_SIZE);
			page_align_next = false;
		}

		if (osec->sh_flags & SHF_ALLOC && osec->sh_flags & SHF_EXECINSTR && osec->sh_type == SHT_PROGBITS) {
			// Force Current Page Alignment
			osec->memalign = align_up(osec->max_align, _LINKER_PAGE_SIZE);
			
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_X | PF_R;
			ophdr->p_align = _LINKER_PAGE_SIZE;

			page_align_next = true;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_type == SHT_NOBITS) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = 0;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = 0;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_W | PF_R;
			ophdr->p_align = _LINKER_PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_flags & SHF_WRITE) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_W | PF_R;
			ophdr->p_align = _LINKER_PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_R;
			ophdr->p_align = _LINKER_PAGE_SIZE;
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
	vaddr = args.base_vaddr + _LINKER_PAGE_SIZE;
	_linker_fix_outsections_addresses_n_offsets(&order, outsecs, objfiles, objfile_count, &vaddr, &file_off);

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

		_linker_free_objfile(objfiles, objfile_count);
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

		_linker_free_objfile(objfiles, objfile_count);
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

		_linker_free_objfile(objfiles, objfile_count);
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
	hdr_phdr->p_align = _LINKER_PAGE_SIZE;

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
			ophdr->p_align = _LINKER_PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_type == SHT_NOBITS) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = 0;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = 0;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_W | PF_R;
			ophdr->p_align = _LINKER_PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC && osec->sh_flags & SHF_WRITE) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_W | PF_R;
			ophdr->p_align = _LINKER_PAGE_SIZE;
		} else if (osec->sh_flags & SHF_ALLOC) {
			ophdr->p_type = PT_LOAD;
			ophdr->p_offset = osec->out_offset;
			ophdr->p_vaddr = osec->out_vaddr;
			ophdr->p_paddr = 0;
			ophdr->p_filesz = osec->size;
			ophdr->p_memsz = osec->padded_size;
			ophdr->p_flags = PF_R;
			ophdr->p_align = _LINKER_PAGE_SIZE;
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

		_linker_free_objfile(objfiles, objfile_count);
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

		_linker_free_objfile(objfiles, objfile_count);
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

	_linker_free_objfile(objfiles, objfile_count);
    return true;
}
