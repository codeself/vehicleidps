LIB_NAME = libnidps-launch.a
MERGELIB_NAME = libnidps.a

CUR_DIR = $(shell pwd)
CUR_DIR_BASE = $(shell basename $(CURDIR))

CUR_SRCS = $(wildcard $(CUR_DIR)/*.c)
CUR_OBJS = $(CUR_SRCS:.c=.o)

CUR_OBJ_DIR = $(CUR_DIR)/.mergeobj/

#LOCAL_LIBS = -lpthread

LOCAL_INCLUDE_DIR := $(addprefix -I, $(shell find ${CUR_DIR} -maxdepth 1 -type d))

ifeq ($(DBG),1)
	CFLAGS = -Og
else
	CFLAGS = -O2
endif

NIDPS_CC_CONF := --with-libpcre-includes=$(BUILD_INC_DIR)/pcre/ --with-libpcre-libraries=$(LIB_DIR) \
				 --with-libyaml-includes=$(BUILD_INC_DIR)/yaml/ --with-libyaml-libraries=$(LIB_DIR) \
				 --with-libjansson-includes=$(BUILD_INC_DIR)/jansson/ --with-libjansson-libraries=$(LIB_DIR) \
				 --with-libpcap-includes=$(BUILD_INC_DIR)/pcappre/ --with-libpcap-libraries=$(LIB_DIR) \
				 --with-libcap_ng-includes=$(BUILD_INC_DIR)/cap-ng/ --with-libcap_ng-libraries=$(LIB_DIR) \
				 --with-zlib-includes=$(BUILD_INC_DIR)/zlib/ --with-zlib-libraries=$(LIB_DIR) \
				 --with-libnet-includes=$(BUILD_INC_DIR)/libnet/ --with-libnet-libraries=$(LIB_DIR)

ifeq ($(DIRECT), 1)
	cmdmk := make
else
	cmdmk := ./configure ${CROSSCOMP_HOST} CPPFLAGS=-I$(BUILD_INC_DIR)/libev/\
				--disable-suricata-update --disable-nspr --disable-nss --enable-libmagic=no \
				${NIDPS_CC_CONF} && make
endif

ifeq ($(strip $(TARGET)),)
	RUST_SLIB_DIR = release
else
	RUST_SLIB_DIR = $(TARGET)/release
endif

all: NIDPS $(LIB_NAME) MERGESLIB INSTALL

%.o: %.c  
	$(CC) -MD -MF $(CUR_DIR_BASE).d $(LOCAL_INCLUDE_DIR) $(BUILD_INCLUDE_DIR) $(CFLAGS) -c $< -o $@

$(LIB_NAME): $(CUR_OBJS)
	$(AR) rcs $@ $^

INSTALL:
	cp $(MERGELIB_NAME) $(OBJ_DIR)
	cp suricata/libhtp/htp/.libs/libhtp.a $(LIB_DIR)
	cp ./suricata/rust/target/$(RUST_SLIB_DIR)/libsuricata.a $(LIB_DIR)/librsnidps.a

NIDPS:
	chmod +x suricata/configure
	cd suricata/ && $(cmdmk)
	cd srwc/ && make

MERGESLIB:
	mkdir -p $(CUR_OBJ_DIR)
	cd $(CUR_OBJ_DIR) && $(AR) x ../$(LIB_NAME)
	cd $(CUR_OBJ_DIR) && $(AR) x ../suricata/src/.libs/libvs-nidps.a
	cd $(CUR_OBJ_DIR) && $(AR) x ../srwc/libnidps-srwc.a
	$(AR) rcs $(MERGELIB_NAME) $(CUR_OBJ_DIR)/*.o

clean:
	rm -f *.a *.o *.d
	rm -rf $(CUR_OBJ_DIR)
	cd suricata && make clean
	cd srwc && make clean
