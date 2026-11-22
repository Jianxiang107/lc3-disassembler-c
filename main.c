#include <stdio.h>
#include <stdlib.h>
#include "disasm.h"

static uint16_t memory[MEMORY_SIZE];

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Usage: %s <program.obj>\n", argv[0]);
        return EXIT_FAILURE;
    }

    uint16_t orig_addr = 0;
    uint16_t max_addr = 0;

    if (!load_obj_file(argv[1], memory, &orig_addr, &max_addr)) {
        fprintf(stderr, "Failed to load LC-3 binary file.\n");
        return EXIT_FAILURE;
    }

    /* Initialize symbol table and register default entry point */
    symbol_table_init();
    symbol_add(orig_addr, "START");

    /* Pass 1: Scan control flow instructions and collect label targets */
    pass1_scan_symbols(memory, orig_addr, max_addr);

    printf("; ==========================================\n");
    printf("; Disassembly Output for: %s\n", argv[1]);
    printf("; .ORIG x%04X\n", orig_addr);
    printf("; ==========================================\n\n");

    /* Pass 2: Iterate through memory and decode instructions/data */
    for (uint16_t pc = orig_addr; pc < max_addr; pc++) {
        /* Heuristic check for ASCII string */
        int str_len = detect_stringz(memory, pc, max_addr);
        if (str_len > 0) {
            const char *lbl = symbol_find(pc);
            if (lbl) printf("%-11s", lbl);
            else     printf("           ");

            printf("x%04X:           .STRINGZ \"", pc);
            for (int i = 0; i < str_len - 1; i++) {
                putchar((char)memory[pc + i]);
            }
            printf("\"\n");
            pc += (str_len - 1); /* Advance PC past string literal */
            continue;
        }

        disassemble_instruction(memory, pc);
    }

    printf("\n; .END\n");

    /* Teardown dynamic memory to prevent memory leaks */
    symbol_table_free();
    return EXIT_SUCCESS;
}