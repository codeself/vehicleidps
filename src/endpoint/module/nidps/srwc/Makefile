#Short-Range Wireless Communication

LIB_NAME = libnidps-srwc.a

CUR_DIR = $(shell pwd)
CUR_DIR_BASE = $(shell basename $(CURDIR))

CUR_SRCS = $(wildcard $(CUR_DIR)/*.c)
CUR_OBJS = $(CUR_SRCS:.c=.o)

ifeq ($(DBG),1)
	CFLAGS = -Og
else
	CFLAGS = -O2
endif

%.o: %.c  
	$(CC) -MD -MF $(CUR_DIR_BASE).d $(LOCAL_INCLUDE_DIR) $(BUILD_INCLUDE_DIR) $(CFLAGS) -c $< -o $@

$(LIB_NAME): $(CUR_OBJS)
	$(AR) rcs $@ $^

clean:
	rm -f *.a *.o *.d
