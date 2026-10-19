CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -g

TARGET = lc3dis
SRCS = main.c disasm.c symbol.c

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS)
clean:
	rm -f $(TARGET)

