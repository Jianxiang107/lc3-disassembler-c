#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

    AnalysisStats stats;
    memset(&stats, 0, sizeof(AnalysisStats));
    stats.total_words = max_addr - orig_addr;

    symbol_table_init();
    symbol_add(orig_addr, "START");

    /* Pass 1: Scan symbols and detect subroutines */
    pass1_scan_symbols(memory, orig_addr, max_addr, &stats);

    printf("; ==========================================\n");
    printf("; Disassembly Output for: %s\n", argv[1]);
    printf("; .ORIG x%04X\n", orig_addr);
    printf("; ==========================================\n\n");

    /* Pass 2: Disassemble instructions and collect metrics */
    for (uint16_t pc = orig_addr; pc < max_addr; pc++) {
        int str_len = detect_stringz(memory, pc, max_addr);
        if (str_len > 0) {
            stats.string_words += str_len;
            const char *lbl = symbol_find(pc);
            if (lbl) printf("%-11s", lbl);
            else     printf("           ");

            printf("x%04X:           .STRINGZ \"", pc);
            for (int i = 0; i < str_len - 1; i++) {
                putchar((char)memory[pc + i]);
            }
            printf("\"\n");
            pc += (str_len - 1);
            continue;
        }

        disassemble_instruction(memory, pc, &stats);
    }

    printf("\n; .END\n");

    /* Output Static Analysis Report */
    print_analysis_report(&stats, orig_addr, max_addr);

    /* Clean up heap allocations */
    symbol_table_free();
    return EXIT_SUCCESS;
}