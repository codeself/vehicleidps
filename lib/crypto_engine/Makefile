
ifeq ($(DBG),1)
	CFLAGS = -Og
else
	CFLAGS = -O2
endif

LIB_NAME = libcryptoengine.a

CUR_DIR = $(shell pwd)
CUR_DIR_BASE = $(shell basename $(CURDIR))
CUR_SRCS = $(wildcard $(CUR_DIR)/*.c)
CUR_OBJS = $(patsubst $(CUR_DIR)/%.c,$(CUR_DIR)/%.o,$(CUR_SRCS))

all: $(LIB_NAME) INSTALL

$(LIB_NAME): $(CUR_OBJS)
	$(AR) rcs $@ $^

INSTALL:
	cp $(LIB_NAME) $(LIB_DIR)
	cp crypto_engine.h $(BUILD_INC_DIR)

%.o: %.c
	$(CC) -MD -MF $(CUR_DIR_BASE).d $(BUILD_INCLUDE_DIR) $(CFLAGS) -c $< -o $@

clean:
	@rm -f *.a *.o *.d
	@echo rm *.a *.o
