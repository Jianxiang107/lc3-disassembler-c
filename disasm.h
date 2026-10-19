#ifndef DISASM_H
#define DISASM_H

#include <stdint.h>
#include <stdbool.h>

// LC-3 memory space
#define MEMORY_SIZE 65536

// Symbol table node
typedef struct Symbol {
    uint16_t address;
    char name[32];
    struct Symbol *next;
} Symbol;

// Symbol table functions
void symbol_table_init(void);
void symbol_add(uint16_t address, const char *name);
const char* symbol_find(uint16_t address);
void symbol_table_free(void);

// Utility and disassembly functions
int16_t sign_extend(uint16_t val, int bits);
uint16_t swap16(uint16_t val);
bool load_obj_file(const char *filename, uint16_t *memory, uint16_t *orig_addr, uint16_t *max_addr);
void decode_basic_instruction(uint16_t instr, uint16_t pc);

#endif
