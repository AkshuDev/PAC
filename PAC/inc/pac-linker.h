#pragma once

#include <stddef.h>
#include <stdbool.h>

typedef enum {
    ELF32,
    ELF64,
    WIN32,
    WIN64,
    BINARY
} LinkerFormat;

typedef struct {
	LinkerFormat out_format;
	size_t base_vaddr;

	char** libs_to_link;
	size_t libs_to_link_count;
} LinkerArgs;

const char* linker_format_to_str(LinkerFormat outformat);
LinkerFormat str_to_linker_format(const char* s);

bool pac_link(char* entry, char* outfile, char** input_files, size_t input_file_count, LinkerArgs args);