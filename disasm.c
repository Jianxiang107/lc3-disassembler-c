#include <stdio.h>
#include <stdlib.h>
#include "disasm.h"

// Convert Big-Endian to Little-Endian for x86
uint16_t swap16(uint16_t val) {
    return (val << 8) | (val >> 8);
}

// Sign extension
int16_t sign_extend(uint16_t val, int bits) {
    if ((val >> (bits - 1)) & 1) {
        val |= (0xFFFF << bits);
    }
    return (int16_t)val;
}

// Read an LC-3 .obj binary file
bool load_obj_file(const char *filename, uint16_t *memory,
                   uint16_t *orig_addr, uint16_t *max_addr) {
    FILE *file = fopen(filename, "rb");
    if (!file) {
        perror("Error opening file");
        return false;
    }

    // 1. Read the 16-bit starting address
    uint16_t orig;
    if (fread(&orig, sizeof(uint16_t), 1, file) != 1) {
        fclose(file);
        return false;
    }
    *orig_addr = swap16(orig);

    // 2. Load instructions into memory sequentially
    uint16_t curr_addr = *orig_addr;
    uint16_t word;
    while (fread(&word, sizeof(uint16_t), 1, file) == 1) {
        memory[curr_addr++] = swap16(word);
        if (curr_addr == 0) break; // Prevent memory address overflow
    }
    *max_addr = curr_addr;

    fclose(file);
    return true;
}

// Core disassembler: Milestone 1 supports ADD, AND, and NOT
void decode_basic_instruction(uint16_t instr, uint16_t pc) {
    uint16_t opcode = (instr >> 12) & 0xF;
    uint16_t dr     = (instr >> 9) & 0x7;
    uint16_t sr1    = (instr >> 6) & 0x7;

    printf("x%04X:  %04X    ", pc, instr);

    switch (opcode) {
        case 0x1: // ADD
            if ((instr >> 5) & 0x1) {
                int16_t imm5 = sign_extend(instr & 0x1F, 5);
                printf("ADD R%d, R%d, #%d\n", dr, sr1, imm5);
            } else {
                uint16_t sr2 = instr & 0x7;
                printf("ADD R%d, R%d, R%d\n", dr, sr1, sr2);
            }
            break;

        case 0x5: // AND
            if ((instr >> 5) & 0x1) {
                int16_t imm5 = sign_extend(instr & 0x1F, 5);
                printf("AND R%d, R%d, #%d\n", dr, sr1, imm5);
            } else {
                uint16_t sr2 = instr & 0x7;
                printf("AND R%d, R%d, R%d\n", dr, sr1, sr2);
            }
            break;

        case 0x9: // NOT
            printf("NOT R%d, R%d\n", dr, sr1);
            break;

        default:
            printf("; Unsupported/Data word in Milestone 1 (Opcode 0x%X)\n", opcode);
            break;
    }
}
