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

    if (!load_obj_file(argv[1], memory, &orig_addr, &max_addr))
    {
        fprintf(stderr, "Failed to load LC-3 binary file.\n");
        return EXIT_FAILURE;
    }

    // Initialize the symbol table and add the starting symbol
    symbol_table_init();
    symbol_add(orig_addr, "START");

    printf("; --- Disassembly of %s ---\n", argv[1]);
    printf("; .ORIG x%04X\n", orig_addr);

    for (uint16_t pc = orig_addr; pc < max_addr; pc++) {
        decode_basic_instruction(memory[pc], pc);
    }

    printf("; .END\n");

    // Free all dynamically allocated symbol nodes to prevent memory leaks
    symbol_table_free();
    return EXIT_SUCCESS;
}
