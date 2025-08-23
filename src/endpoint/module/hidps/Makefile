LIB_NAME = libhidps.a

CUR_DIR = $(shell pwd)
CUR_DIR_BASE = $(shell basename $(CURDIR))
CUR_SRCS = $(shell find $(CUR_DIR) $(CUR_DIR)/vs_audit/ $(CUR_DIR)/statistics/ -name '*.c')
CUR_OBJS = $(CUR_SRCS:.c=.o)

ifeq ($(DBG),1)
	CFLAGS = -Og
else
	CFLAGS = -O2
endif

SLIBS = -Wl,-Bstatic -laudit -lauparse -lcgroup $(TLS_LIB) -lev -ljansson -Wl,-Bdynamic
LOCAL_LIBS = -lpthread

LOCAL_INCLUDE_DIR := $(addprefix -I, $(shell find ${CUR_DIR} -maxdepth 1 -type d))

all: $(LIB_NAME) INSTALL

%.o: %.c  
	$(CC) -MD -MF $(CUR_DIR_BASE).d $(LOCAL_INCLUDE_DIR) $(BUILD_INCLUDE_DIR) $(CFLAGS) -c $< -o $@

$(LIB_NAME): $(CUR_OBJS)
	$(AR) rcs $@ $^

INSTALL:
	cp $(LIB_NAME) $(OBJ_DIR)

clean:
	rm -f *.a *.o *.d
	rm -f vs_audit/*.o
	rm -f statistics/*.o
