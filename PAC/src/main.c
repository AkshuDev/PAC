#include <stdlib.h>
#include <stdio.h>
#include <stdbool.h>
#include <string.h>
#include <getopt.h>

#include <pac.h>

#include <pac-err.h>
#include <pac-extra.h>

#include <pac-lexer.h>
#include <pac-parser.h>
#include <pac-asm.h>
#include <pac-linker.h>

// Encoders
#include <pac-encoder.h>

typedef struct {
    char* output_file;
    char** input_files;
    size_t input_count;

	char** inc_dirs;
	size_t inc_dirs_count;
    
	enum Architecture arch;
    size_t bits;

	bool verbose;
    bool debug_symbols;
    bool lexout;
    bool parseout;
    bool asmout;
    bool savetemps;
    bool only_asm;
	bool only_link;
    bool unlocked;

    char* entry_label;
	LinkerArgs linker_args;
} Args;

static Args args = {0};
static char** encoded_files = NULL;

static void print_usage(const char* prog) {
    printf("Usage: %s -o <output_file> [--verbose] <input_files...>\n", prog);
    printf("Options:\n");
    printf("\t-o, --output <file>       Set output file (required)\n");
    printf("\t-v, --verbose             Enable verbose output\n");
    printf("\t-h, --help                Show this help message\n");
    printf("\t-d, --debug               Include debug symbols\n");
    printf("\t--version                 Display Version information and quit\n");
    printf("\t--lexout                  Stop after lexing and print tokens\n");
    printf("\t--parseout                Stop after parsing and print AST Nodes\n");
    printf("\t--asmout                  Stop after assembling and print IR Instructions\n");
    printf("\t--savetemp                Pause after core stages such as Assembling and save contents into a file in current dir named asave.<extension>\n");
    printf("\t--only-asm                Stop after encoding and do not link\n");
	printf("\t--only-link               Do not do any sort of assembly, direcly link input files\n");
	printf("\t            - Important Note, the inbuilt linker only supports Linking ELF64 Object files to supported formats such as ELF32\n");
    printf("\t-a, --arch <architecture> Target architecture (default: host, fallback: x86_64)\n");
    printf("\t-b, --bits <16|32|64>     Target bits (default: 64)\n");
    printf("\t-t, --base                Base Virtual Address (default: 0x400000 (linux) and 0x140000000 (windows))\n");
    printf("\t-e, --entry               Provide Entry Label/Function (default: The first Label/Function)\n");
    printf("\t-f, --format <elf64/elf32/win64/win32/binary> Target output format (default: elf64)\n");
	printf("\t-I, --includes <dir>      Provide include directories for the assembly files\n");
	printf("\t-l, --link <name>         Link with the following library\n");
    printf("\t--unlock                  Allows the use of privilaged instructions\n");
	printf("\t--err-info <code>         Get Information on any PAC Status/Exit Code\n");
}

static bool parse_args(int argc, char** argv, Args* args) {
    // Defaults
    args->output_file = NULL;
    args->input_files = NULL;
    args->input_count = 0;
    args->verbose = false;
    args->arch = host_arch();
	if (args->arch == UNKNOWN_ARCH) {
		char arch[256];
		archenum_to_archs(args->arch, arch);
		fprintf(stderr, COLOR_YELLOW "Warning: Unsupported HOST Archiecture '%s'\n\tDefaulting to x86_64\n" COLOR_RESET, arch);
		args->arch = x86_64;
	}
    args->bits = 64;
    args->debug_symbols = false;
    args->lexout = false;
    args->parseout = false;
    args->asmout = false;
	args->inc_dirs = NULL;
	args->inc_dirs_count = 0;
    #ifdef __WIN32
    args->linker_args.base_vaddr = 0x140000000;
    #else
    args->linker_args.base_vaddr = 0x400000;
    #endif
    args->savetemps = false;
    args->entry_label = NULL;
    args->linker_args.out_format = ELF64;
    args->only_asm = false;
	args->only_link = false;
    args->unlocked = false;
	args->linker_args.libs_to_link = NULL;
	args->linker_args.libs_to_link_count = 0;

	size_t inc_dir_cap = 0;
	size_t libs_to_link_cap = 0;

	enum PAC_Errors cleanup_n_exit_retcode = PAC_Success;
	bool cleanup_n_exit_normalret = false;

    // Define long options
    static struct option long_options[] = {
        {"output", required_argument, 0, 'o'},
        {"verbose", no_argument, 0, 'v'},
        {"help", no_argument, 0, 'h'},
        {"debug", no_argument, 0, 'd'},
        {"arch", required_argument, 0, 'a'},
        {"bits", required_argument, 0, 'b'},
        {"lexout", no_argument, 0, 1000},
        {"parseout", no_argument, 0, 1001},
        {"asmout", no_argument, 0, 1002},
        {"base", required_argument, 0, 't'},
        {"savetemp", no_argument, 0, 1003},
        {"entry", required_argument, 0, 'e'},
        {"version", no_argument, 0, 1004},
        {"format", required_argument, 0, 'f'},
        {"only-asm", no_argument, 0, 1005},
        {"unlock", no_argument, 0, 1006},
		{"includes", required_argument, 0, 'I'},
		{"only-link", no_argument, 0, 1007},
		{"err-info", required_argument, 0, 1008},
		{"link", required_argument, 0, 'l'},
        {0, 0, 0, 0}
    };

    int opt;
    int option_index = 0;

    while ((opt = getopt_long(argc, argv, "o:vhda:b:t:e:f:I:l:", long_options, &option_index)) != -1) {
        switch (opt) {
            case 'o': args->output_file = optarg; break;
            case 'v': args->verbose = true; break;

            case 'h': {
                print_usage(argv[0]);

				cleanup_n_exit_normalret = false;
				cleanup_n_exit_retcode = PAC_Success;
				goto cleanup_n_exit;
			}

            case 'd': args->debug_symbols = true; break;
			
            case 'a': {
                args->arch = archs_to_archenum(optarg);
                if (args->arch == UNKNOWN_ARCH) {
					fprintf(stderr, COLOR_RED "Error: Unknown Architecture [%s]\n" COLOR_RESET, optarg);
                    goto error;
                }
                break;
			}
            case 'b': {
                args->bits = (size_t)strtoul(optarg, NULL, 0);
                if (args->bits != 16 && args->bits != 32 && args->bits != 64) {
					fprintf(stderr, COLOR_RED "Error: Bits must be 16/32/64\n" COLOR_RESET);
                    goto error;
                }
                break;
			}

            case 1000:  args->lexout = true;  break;
            case 1001: args->parseout = true; break;
            case 1002: args->asmout = true; break;
            
			case 't': {
				if (optarg) {
                	if (optarg[0] == '0' && optarg[1] == 'o')
						args->linker_args.base_vaddr = (size_t)strtoul((const char*)((uint8_t*)optarg+2), NULL, 8);
					else
						args->linker_args.base_vaddr = (size_t)strtoul(optarg, NULL, 0);
				}
                break;
			}

            case 1003: args->savetemps = true; break;
            case 'e': args->entry_label = optarg; break;

            case 1004: {
				printf(COLOR_GREEN __PAC_FULL_INFO__ COLOR_RESET);

				cleanup_n_exit_normalret = false;
                cleanup_n_exit_retcode = PAC_Success;
				goto cleanup_n_exit;
			}
            case 'f': {
                args->linker_args.out_format = str_to_linker_format(optarg);
                if (args->linker_args.out_format == (LinkerFormat)-1) {
					fprintf(stderr, COLOR_RED "Error: Unknown Output format: %s\n" COLOR_CYAN "Tip: Supported Output formats are: elf64/elf32/win64/win32\n" COLOR_RESET, optarg);
                    goto error;
                }
                break;
			}

            case 1005: args->only_asm = true; break;
            case 1006: args->unlocked = true; break;

			case 'I': {
				if (args->inc_dirs_count + 1 >= inc_dir_cap || !args->inc_dirs) {
					char** np = args->inc_dirs ? realloc(args->inc_dirs, sizeof(char*) * (inc_dir_cap + 4)) : (char**)calloc(4, sizeof(char**));
					if (!np) {
						fprintf(stderr, COLOR_RED "Error: Failed to (re)allocate include dirs\n" COLOR_RESET);
						goto error;
					} else {
						inc_dir_cap = args->inc_dirs ? inc_dir_cap + 4 : 4;
						args->inc_dirs = np;
					}
				}
				if (args->inc_dirs_count + 1 < inc_dir_cap) {
					args->inc_dirs[args->inc_dirs_count++] = optarg;
				}
				break;
			}

			case 1007: args->only_link = true; break;

			case 1008: {
				enum PAC_Errors code = (enum PAC_Errors)strtoul(optarg, NULL, 10);
				printf("Status Code '%s' Information =>\n\t%s\n", optarg, PAC_ErrorString(code));
				
				cleanup_n_exit_normalret = false;
				cleanup_n_exit_retcode = PAC_Success;
				goto cleanup_n_exit;
			}
			case 'l': {
				if (args->linker_args.libs_to_link_count + 1 >= libs_to_link_cap || !args->linker_args.libs_to_link) {
					char** np = args->linker_args.libs_to_link ? realloc(args->linker_args.libs_to_link, sizeof(char*) * (libs_to_link_cap + 4)) : (char**)calloc(4, sizeof(char**));
					if (!np) {
						fprintf(stderr, COLOR_RED "Error: Failed to (re)allocate 'to-link library' list!\n" COLOR_RESET);
						goto error;
					} else {
						libs_to_link_cap = args->inc_dirs ? inc_dir_cap + 4 : 4;
						args->linker_args.libs_to_link = np;
					}
				}
				if (args->linker_args.libs_to_link_count + 1 < libs_to_link_cap) {
					args->linker_args.libs_to_link[args->linker_args.libs_to_link_count++] = optarg;
				}
				break;
			}

            case '?': // unknown option
            default: {
				print_usage(argv[0]);

				error: {
					cleanup_n_exit_normalret = true;
					cleanup_n_exit_retcode = PAC_Error_ArgumentInvalidUsage;
					goto cleanup_n_exit;
				}
			}
        }
    }

	if (args->inc_dirs_count < 1 && args->inc_dirs) {
		free(args->inc_dirs);
		args->inc_dirs = NULL;
	}
	if (args->linker_args.libs_to_link_count < 1 && args->linker_args.libs_to_link) {
		free(args->linker_args.libs_to_link);
		args->linker_args.libs_to_link = NULL;
	}

    // Remaining arguments are input files
    args->input_count = argc - optind;
    if (args->input_count <= 0) {
        fprintf(stderr, COLOR_RED "Error: At least one input file is required\n" COLOR_RESET);

		cleanup_n_exit_normalret = true;
		cleanup_n_exit_retcode = PAC_Error_ArgumentInvalidUsage;
        goto cleanup_n_exit;
    }

    args->input_files = &argv[optind]; // point to remaining args

    // Validate output file
    if (!args->output_file && !args->lexout && !args->parseout && !args->asmout) {
        fprintf(stderr, COLOR_RED "Error: Output file is required, unless --lexout/--parseout/--asmout\n" COLOR_RESET);
        
		cleanup_n_exit_normalret = true;
		cleanup_n_exit_retcode = PAC_Error_ArgumentInvalidUsage;
        goto cleanup_n_exit;
    }

    return true;

	cleanup_n_exit: {
		if (args->inc_dirs) {
			free(args->inc_dirs);
			args->inc_dirs = NULL; 
		}
		args->inc_dirs_count = 0;

		if (args->linker_args.libs_to_link) {
			free(args->linker_args.libs_to_link);
			args->linker_args.libs_to_link = NULL;
		}
		args->linker_args.libs_to_link_count = 0;

		if (cleanup_n_exit_normalret) {
			if (cleanup_n_exit_retcode == PAC_Success) return true;
			else return false;
		} else exit(cleanup_n_exit_retcode);
	}
}

static char* read_file(const char* path, size_t* len) {
    FILE* f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, COLOR_RED "Error: Cannot open file '%s'\n" COLOR_RESET, path);
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    size_t size = ftell(f);
    rewind(f);

    char* buffer = malloc(size + 1);
    fread(buffer, 1, size, f);
    buffer[size] = '\0';
    fclose(f);
    *len = size;
    return buffer;
}

static void perform_lexout(Args* args, char** file_l, int idx, int count) {
    char* file = file_l[idx];
    printf(COLOR_CYAN "Lexing file: %s\n" COLOR_RESET, file);
    size_t len = 0;
    char* src = read_file(file, &len);
	if (!src) exit(PAC_Error_FileReadFailed);
	
    Lexer lx = init_lexer(src, len, file);
    Token tk;

    while (1) {
        tk = next_token(&lx);
        if (tk.type == SP_EOF) {
            free(tk.lexeme); // free EOF
            break;
        }
        printf(COLOR_GREEN "[%3zu:%-3zu]" COLOR_RESET " %-20s '%s'\n", tk.line, tk.column, token_type_to_str(tk.type), tk.lexeme);
        free(tk.lexeme);
    }

    free(src);
    
    if (count > idx + 1) {
        perform_lexout(args, file_l, idx + 1, count);
    }
}

static void perform_parseout(Args* args, char** file_l, int idx, int count) {
    char* file = file_l[idx];
    printf(COLOR_CYAN "Parsing file: %s\n" COLOR_RESET, file);
    size_t len = 0;
    char* src = read_file(file, &len);
	if (!src) exit(PAC_Error_FileReadFailed);

    Lexer lx = init_lexer(src, len, file);
    Parser parser = init_parser(&lx);
	parser.inc_dirs = args->inc_dirs;
	parser.inc_dir_count = args->inc_dirs_count;
    parse_symbols(&parser); // get all symbols first

    lx = init_lexer(src, len, file);
    parser = init_parser(&lx);
	parser.inc_dirs = args->inc_dirs;
	parser.inc_dir_count = args->inc_dirs_count;
    ASTNode* root = parse_program(&parser);

    char output[512];
    for (size_t i = 0; i < root->child_count; i++) {
        ASTNode* node = root->children[i];
        ast_to_str(node, output, sizeof(output));
        printf(COLOR_GREEN "[AST]" COLOR_RESET " %s\n", output);
    }

    free_ast(root);
    free(src);

    if (count > idx + 1) {
        perform_parseout(args, file_l, idx + 1, count);
    }
}

static void perform_asmout(char** file_l, Args* args, int idx, int count) {
    char* file = file_l[idx];
    printf(COLOR_CYAN "Assembling file: %s\n" COLOR_RESET, file);
    size_t len = 0;
    char* src = read_file(file, &len);
	if (!src) exit(PAC_Error_FileReadFailed);

    Lexer lx = init_lexer(src, len, file);
    Parser parser = init_parser(&lx);
	parser.inc_dirs = args->inc_dirs;
	parser.inc_dir_count = args->inc_dirs_count;

    parse_symbols(&parser); // get all symbols first
    lx = init_lexer(src, len, file);
    parser = init_parser(&lx);
	parser.inc_dirs = args->inc_dirs;
	parser.inc_dir_count = args->inc_dirs_count;

    ASTNode* root = parse_program(&parser);

    Assembler asmctx;
    SectionTable sectable;
    SymbolTable symtable;

    sectable.base = args->linker_args.base_vaddr;

    init_assembler(&asmctx, &lx, &parser, args->bits, args->arch, root, &symtable, &sectable, args->entry_label);
    symtab_init(&symtable);
    assembler_collect_symbols(&asmctx, file);

    IRList irlist = assemble(&asmctx);

    print_ir_list(&irlist);
    print_symtab(&symtable, &sectable);
    print_sectab(&sectable);

    free_ast(root); // No need for AST nodes anymore

    free_ir_list(&irlist);
    symtab_free(&symtable);
    section_free(&sectable);
    free(src);

    if (count > idx + 1) {
        perform_asmout(file_l, args, idx + 1, count);
    }
}

static void on_exit(void) {
	if (encoded_files) {
		if (args.input_count > 1) {
			for (size_t i = 0; i < args.input_count; i++) {
				char* outfile = encoded_files[i];
				if (!outfile) continue;
				
				if (!args.savetemps && !args.only_asm) remove(outfile);
				if (encoded_files[i]) free(encoded_files[i]);
			}
		} else {
			if (encoded_files[0]) {
				if (args.only_asm && !args.savetemps)
					rename(encoded_files[0], args.output_file);
				else if (!args.savetemps)
					remove(encoded_files[0]);

				free(encoded_files[0]);
			}
		}
		free(encoded_files);
		encoded_files = NULL;
	}
    
	if (args.inc_dirs) {
		free(args.inc_dirs);
		args.inc_dirs = NULL;
	}
}

int main(int argc, char** argv) {
	atexit(on_exit);

    if (!parse_args(argc, argv, &args)) {
        return PAC_Error_ArgumentInvalidUsage;
    }

	if (args.verbose) {
		printf("Verbose mode enabled\n");
		printf("Target Information:\n");
		
		char arch[256];
		archenum_to_archs(args.arch, arch);
		printf("\tTarget Architecture: %s\n", arch);
		printf("\tTarget Bits: %zu\n", args.bits);
		printf("\tTarget File: %s\n", args.output_file);
		const char* tmode = args.only_asm ? (args.only_link ? "Link Only" : "Assemble Only") : "Assemble + Link";
		if (args.parseout || args.lexout) {
			tmode = args.parseout ? "Parse + Show AST" : "Lex + Show Tokens";
		} else if (args.asmout) {
			tmode = "Assemble + Show IR";
		} else if (!args.only_asm) {
			printf("\tTarget Format: %s\n", linker_format_to_str(args.linker_args.out_format));
		}
		printf("\tTarget Mode: %s\n", tmode);

		printf("Host Information:\n");
		enum Architecture arche = host_arch();
		archenum_to_archs(arche, arch);
		printf("\tHost Architecture: %s\n", arch);
		printf("\tHost Bits: %u\n", arch_bits(arche));
	}

    if (args.lexout) {
        perform_lexout(&args, args.input_files, 0, args.input_count);
        return PAC_Success;
    }

    if (args.parseout) {
        perform_parseout(&args, args.input_files, 0, args.input_count);
        return PAC_Success;
    }

    if (args.asmout) {
        perform_asmout(args.input_files, &args, 0, args.input_count);
        return PAC_Success;
    }

	if (args.only_link) {
		if (!pac_link(args.entry_label, args.output_file, args.input_files, (size_t)args.input_count, args.linker_args))
			return PAC_Error_Unknown;
		return PAC_Success;
	}

    encoded_files = calloc(args.input_count, 128);
    
    for (size_t i = 0; i < args.input_count; i++){    
        size_t len = 0;
        char* src = read_file(args.input_files[i], &len);
		if (!src) exit(PAC_Error_FileReadFailed);

        Lexer lexer = init_lexer(src, len, args.input_files[i]);
        Parser parser = init_parser(&lexer);
		parser.inc_dirs = args.inc_dirs;
		parser.inc_dir_count = args.inc_dirs_count;
        
        parse_symbols(&parser);
        lexer = init_lexer(src, len, args.input_files[i]);
        parser = init_parser(&lexer);
		parser.inc_dirs = args.inc_dirs;
		parser.inc_dir_count = args.inc_dirs_count;

        ASTNode* root = parse_program(&parser);

        SectionTable sectab;
        SymbolTable symtab;

        symtab_init(&symtab);

        Assembler assembler;
        init_assembler(&assembler, &lexer, &parser, (size_t)args.bits, args.arch, root, &symtab, &sectab, args.entry_label);

        assembler_collect_symbols(&assembler, args.input_files[i]);
        IRList irlist = assemble(&assembler);
        
        free_ast(root);

        char outfile[128];
        snprintf(outfile, sizeof(outfile), "asave.%zu.paco", i);
        encoded_files[i] = (char*)malloc(128);
        strcpy(encoded_files[i], outfile);

        if (args.arch == x86 && args.bits == 64) {
            fprintf(stderr, COLOR_YELLOW "Warning: x86 does not support 64-bit, if the default is being used then ignore. Changing bits to 32...\n" COLOR_RESET);
            args.bits = 32;
        }

        if (!encode(&assembler, outfile, &irlist, args.bits, args.unlocked, args.arch)) {
			free(src);
			free_relocs(&sectab);
			symtab_free(&symtab);
			free_ir_list(&irlist);
			section_free(&sectab);

			exit(PAC_Error_Unknown);
		}

        free(src);
        free_relocs(&sectab);
        symtab_free(&symtab);
        free_ir_list(&irlist);
        section_free(&sectab);
    }

	bool linking_success = true;
    if (!args.only_asm) {
		linking_success = pac_link(args.entry_label, args.output_file, encoded_files, args.input_count, args.linker_args);
	}

    if (encoded_files) {
		if (args.input_count > 1) {
			for (size_t i = 0; i < args.input_count; i++) {
				char* outfile = encoded_files[i];
				if (!outfile) continue;
				
				if (!args.savetemps && !args.only_asm) remove(outfile);
				if (encoded_files[i]) free(encoded_files[i]);
			}
		} else {
			if (encoded_files[0]) {
				if (args.only_asm && !args.savetemps)
					rename(encoded_files[0], args.output_file);
				else if (!args.savetemps)
					remove(encoded_files[0]);

				free(encoded_files[0]);
			}
		}
		free(encoded_files);
		encoded_files = NULL;
	}
	if (args.inc_dirs) {
		free(args.inc_dirs);
		args.inc_dirs = NULL;
		args.inc_dirs_count = 0;
	}

    return linking_success ? PAC_Success : PAC_Error_LinkingFailed;
}