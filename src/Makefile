# Compiler
CC = gcc

# Directories (relative to src/)
HEADERS_DIR = ../headers
BIN_DIR = ../bin

# Platform detection
ifeq ($(OS),Windows_NT)
    PLATFORM = Windows
    LDFLAGS = -lsodium -lz -lws2_32
    RM = del /Q
    BINEXT = .exe
    MKDIR = if not exist "..\bin" mkdir "..\bin"
else
    PLATFORM = Unix
    LDFLAGS = -lsodium -lz
    RM = rm -f
    BINEXT =
    MKDIR = mkdir -p $(BIN_DIR)
endif

# Flags
CFLAGS = -std=c11 -O2 -Wall -D_POSIX_C_SOURCE=200809L -I$(HEADERS_DIR)

# Sources
CORE_SRC  = replay_window.c frame.c hkdf.c send_window.c fragment.c \
            cbor_helper.c command.c ota.c compress.c config.c
SRV_SRC   = lite_iop_server.c $(CORE_SRC)
CLI_SRC   = lite_iop_client.c $(CORE_SRC)
SDK_SRC   = liteiop.c $(CORE_SRC)
EXAMPLE_SRC    = example_sdk_usage.c
EXAMPLE_SRV_SRC = example_server_sdk.c

# Binaries
SRV_BIN         = $(BIN_DIR)/server$(BINEXT)
CLI_BIN         = $(BIN_DIR)/client$(BINEXT)
SDK_LIB         = $(BIN_DIR)/libliteiop.a
EXAMPLE_BIN     = $(BIN_DIR)/example$(BINEXT)
EXAMPLE_SRV_BIN = $(BIN_DIR)/example_server$(BINEXT)
SIGN_FW_BIN     = $(BIN_DIR)/sign_firmware$(BINEXT)

all: $(SRV_BIN) $(CLI_BIN) $(SDK_LIB) $(EXAMPLE_BIN) $(EXAMPLE_SRV_BIN) $(SIGN_FW_BIN)

$(SRV_BIN): $(SRV_SRC)
	$(MKDIR)
	$(CC) $(CFLAGS) -o $@ $(SRV_SRC) $(LDFLAGS)

$(CLI_BIN): $(CLI_SRC)
	$(MKDIR)
	$(CC) $(CFLAGS) -o $@ $(CLI_SRC) $(LDFLAGS)

# SDK static library — what third-party developers link against
$(SDK_LIB): $(SDK_SRC)
	$(MKDIR)
	$(CC) $(CFLAGS) -c $(SDK_SRC)
	ar rcs $@ $(patsubst %.c,%.o,$(SDK_SRC))
	rm -f *.o

# SDK device-side example
$(EXAMPLE_BIN): $(EXAMPLE_SRC) $(SDK_LIB)
	$(MKDIR)
	$(CC) $(CFLAGS) -o $@ $(EXAMPLE_SRC) -L$(BIN_DIR) -lliteiop $(LDFLAGS)

# SDK server-side example
$(EXAMPLE_SRV_BIN): $(EXAMPLE_SRV_SRC) $(SDK_LIB)
	$(MKDIR)
	$(CC) $(CFLAGS) -o $@ $(EXAMPLE_SRV_SRC) -L$(BIN_DIR) -lliteiop $(LDFLAGS)

# Offline firmware signing tool (CVE-006). Run --gen-keys once; keep .sk offline.
$(SIGN_FW_BIN): sign_firmware.c
	$(MKDIR)
	$(CC) $(CFLAGS) -o $@ sign_firmware.c $(LDFLAGS)

clean:
ifeq ($(OS),Windows_NT)
	if exist "..\bin\*.exe" del "..\bin\*.exe"
	if exist "..\bin\*.o"   del "..\bin\*.o"
	if exist "..\bin\*.a"   del "..\bin\*.a"
	if exist *.o del *.o
else
	rm -f $(BIN_DIR)/* *.o
endif

.PHONY: all clean
