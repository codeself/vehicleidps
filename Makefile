PROJECT_ROOT := $(shell pwd)

DBG := 0

BUILD ?=$(PROJECT_ROOT)/build

OBJ_DIR:=$(BUILD)/obj
BIN_DIR:=$(BUILD)/bin
LIB_DIR:=$(BUILD)/lib
BUILD_INC_DIR:=$(BUILD)/include
OPENSOURCE_DIR:=$(BUILD)/opensource

AUDIT_INC_DIR:=$(BUILD_INC_DIR)/audit/
LIBEV_INC_DIR:=$(BUILD_INC_DIR)/libev/
LICGROUP_INC_DIR:=$(BUILD_INC_DIR)/libcgroup/
MBEDTLS_INC_DIR:=$(BUILD_INC_DIR)/mbedtls/
OPENSSL_INC_DIR:=$(BUILD_INC_DIR)/openssl/
JANSSON_INC_DIR:=$(BUILD_INC_DIR)/jansson/
YAML_INC_DIR:=$(BUILD_INC_DIR)/yaml/
PCRE_INC_DIR:=$(BUILD_INC_DIR)/pcre/
ZLIB_INC_DIR:=$(BUILD_INC_DIR)/zlib/
PCAP_INC_DIR:=$(BUILD_INC_DIR)/pcappre/
CAPNG_INC_DIR:=$(BUILD_INC_DIR)/cap-ng/
LZ4_INC_DIR:=$(BUILD_INC_DIR)/lz4/
LIBNET_INC_DIR:=$(BUILD_INC_DIR)/libnet/
LIBHL_INC_DIR:=$(BUILD_INC_DIR)/hl/

default: vstarget

NEED_DIR := $(OBJ_DIR) $(BIN_DIR) $(LIB_DIR) \
	$(BUILD_INC_DIR) $(OPENSOURCE_DIR) $(AUDIT_INC_DIR) \
	$(LIBEV_INC_DIR) $(LICGROUP_INC_DIR) $(MBEDTLS_INC_DIR) \
	$(JANSSON_INC_DIR) $(YAML_INC_DIR) $(PCRE_INC_DIR) $(ZLIB_INC_DIR) \
	$(PCAP_INC_DIR) $(CAPNG_INC_DIR) $(LZ4_INC_DIR) $(LIBNET_INC_DIR) \
	$(LIBHL_INC_DIR) $(OPENSSL_INC_DIR)

prepare_dirs:
	@echo "Prepare directories..."
	@for dir in $(NEED_DIR); do \
        if [ ! -d $$dir ]; then \
            echo "Creating $$dir directory..."; \
            mkdir -p $$dir; \
        fi \
    done

#header file path
INCLUDE_DIR := $(addprefix -I, $(shell find ${PROJECT_ROOT}/src -maxdepth 6 -type d))
BUILD_INCLUDE_DIR += $(addprefix -I, $(shell find ${BUILD_INC_DIR} -maxdepth 6 -type d 2>/dev/null))

#set cross compiler host
ifeq ($(strip $(TARGET)),)
	CROSSCOMP_HOST =
else
	CROSSCOMP_HOST = --host=$(TARGET)
endif

ifeq ($(VS_TLS_OPENSSL),1)
TLS_LIB = -lcrypto -lssl
define TLS_BUILD
	@echo "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@ compile lib openssl @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@"
	cd ${OPENSOURCE_DIR}/openssl-openssl-3.2.3 && ./config -fPIC no-shared ${CROSSCOMP_HOST} && make
	@cp ${OPENSOURCE_DIR}/openssl-openssl-3.2.3/libcrypto.a ${LIB_DIR}
	@cp ${OPENSOURCE_DIR}/openssl-openssl-3.2.3/libssl.a ${LIB_DIR}
	@cp -R ${OPENSOURCE_DIR}/openssl-openssl-3.2.3/include/crypto ${OPENSSL_INC_DIR}
	@cp -R ${OPENSOURCE_DIR}/openssl-openssl-3.2.3/include/openssl ${OPENSSL_INC_DIR}
endef
else
TLS_LIB = -lmbedcrypto -lmbedtls -lmbedx509
define TLS_BUILD
	@echo "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@ compile lib mbedtls @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@"
	cd ${OPENSOURCE_DIR}/mbedtls-3.6.0 && make lib "CFLAGS = -std=c99 -O0"
	@cp ${OPENSOURCE_DIR}/mbedtls-3.6.0/library/*.a ${LIB_DIR}
	@cp -R ${OPENSOURCE_DIR}/mbedtls-3.6.0/include/ ${MBEDTLS_INC_DIR}
endef
endif

export DBG INCLUDE_DIR BUILD_INCLUDE_DIR BUILD OBJ_DIR BIN_DIR LIB_DIR BUILD_INC_DIR OPENSOURCE_DIR CROSSCOMP_HOST TLS_LIB

LIBAUDIT_CONF_OPT = --disable-option-checking --disable-silent-rules --disable-dependency-tracking \
					--disable-libtool-lock --disable-listener --disable-zos-remote

LIBCGROUP_CONF_OPT = --enable-pam=no --enable-daemon=no --enable-python=no --enable-systemd=no --enable-tools=no

LIBCAPNG_CONF_OPT = --with-python3=no

opensource:
	@unzip -q -o ${PROJECT_ROOT}/opencode/audit-userspace-3.1.1.zip -d ${OPENSOURCE_DIR}
	@unzip -q -o ${PROJECT_ROOT}/opencode/libcgroup-release-3.1.zip -d ${OPENSOURCE_DIR}
	@tar -xkf ${PROJECT_ROOT}/opencode/libev-4.33.tar.gz -C ${OPENSOURCE_DIR} --overwrite
	@tar -xkf ${PROJECT_ROOT}/opencode/mbedtls-3.6.0.tar.bz2 -C ${OPENSOURCE_DIR} --overwrite
	@unzip -q -o ${PROJECT_ROOT}/opencode/jansson-2.14.zip -d ${OPENSOURCE_DIR}
	@unzip -q -o ${PROJECT_ROOT}/opencode/suricata/lib/libyaml-0.2.5.zip -d ${OPENSOURCE_DIR}
	@tar -xkf ${PROJECT_ROOT}/opencode/suricata/lib/pcre-8.45.tar.gz -C ${OPENSOURCE_DIR} --overwrite
	@unzip -q -o ${PROJECT_ROOT}/opencode/zlib-1.3.1.zip -d ${OPENSOURCE_DIR}
	@unzip -q -o ${PROJECT_ROOT}/opencode/suricata/lib/libpcap-libpcap-1.10.4.zip -d ${OPENSOURCE_DIR}
	@unzip -q -o ${PROJECT_ROOT}/opencode/suricata/lib/libcap-ng-0.8.5.zip -d ${OPENSOURCE_DIR}
	@unzip -q -o ${PROJECT_ROOT}/opencode/suricata/lib/lz4-1.9.4.zip -d ${OPENSOURCE_DIR}
	@unzip -q -o ${PROJECT_ROOT}/opencode/suricata/lib/libnet-1.3.zip -d ${OPENSOURCE_DIR}
	@unzip -q -o ${PROJECT_ROOT}/opencode/libhl-libhl-3.1.zip -d ${OPENSOURCE_DIR}
	@unzip -q -o ${PROJECT_ROOT}/opencode/openssl-openssl-3.2.3.zip -d ${OPENSOURCE_DIR}
	@echo "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@ compile lib audit @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@"
	cd ${OPENSOURCE_DIR}/audit-userspace-3.1.1 && ./autogen.sh && ./configure ${CROSSCOMP_HOST} $(LIBAUDIT_CONF_OPT) && make
	@cp ${OPENSOURCE_DIR}/audit-userspace-3.1.1/lib/.libs/libaudit.a ${LIB_DIR}
	@cp ${OPENSOURCE_DIR}/audit-userspace-3.1.1/auparse/.libs/libauparse.a ${LIB_DIR}
	@cp ${OPENSOURCE_DIR}/audit-userspace-3.1.1/lib/libaudit.h ${AUDIT_INC_DIR}
	@cp ${OPENSOURCE_DIR}/audit-userspace-3.1.1/auparse/auparse.h ${AUDIT_INC_DIR}
	@cp ${OPENSOURCE_DIR}/audit-userspace-3.1.1/src/auditctl-llist.h ${AUDIT_INC_DIR}
	@cp ${OPENSOURCE_DIR}/audit-userspace-3.1.1/src/auditd-event.h ${AUDIT_INC_DIR}
	@cp ${OPENSOURCE_DIR}/audit-userspace-3.1.1/src/auditd-config.h ${AUDIT_INC_DIR}
	@cp ${OPENSOURCE_DIR}/audit-userspace-3.1.1/config.h ${AUDIT_INC_DIR}
	@cp ${OPENSOURCE_DIR}/audit-userspace-3.1.1/auparse/auparse-defs.h ${AUDIT_INC_DIR}
	@echo "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@ compile lib cgroup @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@"
	cd ${OPENSOURCE_DIR}/libcgroup-release-3.1 && ./configure ${CROSSCOMP_HOST} $(LIBCGROUP_CONF_OPT) && make
	@cp ${OPENSOURCE_DIR}/libcgroup-release-3.1/src/.libs/libcgroup.a ${LIB_DIR}
	@cp -R ${OPENSOURCE_DIR}/libcgroup-release-3.1/include/ ${LICGROUP_INC_DIR}
	@echo "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@   compile lib ev   @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@"
	cd ${OPENSOURCE_DIR}/libev-4.33 && ./configure ${CROSSCOMP_HOST} && make
	@cp ${OPENSOURCE_DIR}/libev-4.33/.libs/libev.a ${LIB_DIR}
	@cp ${OPENSOURCE_DIR}/libev-4.33/ev.h ${LIBEV_INC_DIR}
	@cp ${OPENSOURCE_DIR}/libev-4.33/event.h ${LIBEV_INC_DIR}
	$(TLS_BUILD)
	@echo "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@ compile lib jansson @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@"
	cd ${OPENSOURCE_DIR}/jansson-2.14 && autoreconf -fi && ./configure ${CROSSCOMP_HOST} && make CFLAGS="-fPIC"
	@cp ${OPENSOURCE_DIR}/jansson-2.14/src/.libs/libjansson.a ${LIB_DIR}
	@cp ${OPENSOURCE_DIR}/jansson-2.14/src/jansson.h ${JANSSON_INC_DIR}
	@cp ${OPENSOURCE_DIR}/jansson-2.14/src/jansson_config.h ${JANSSON_INC_DIR}
	@echo "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@ compile lib yaml @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@"
	cd ${OPENSOURCE_DIR}/libyaml-0.2.5 && ./bootstrap && ./configure ${CROSSCOMP_HOST} && make CFLAGS="-fPIC"
	@cp ${OPENSOURCE_DIR}/libyaml-0.2.5/include/*.h ${YAML_INC_DIR}
	@cp ${OPENSOURCE_DIR}/libyaml-0.2.5/src/.libs/libyaml.a ${LIB_DIR}
	@echo "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@ compile lib pcre @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@"
	cd ${OPENSOURCE_DIR}/pcre-8.45 && ./configure ${CROSSCOMP_HOST} --enable-jit && make CFLAGS="-fPIC"
	@cp ${OPENSOURCE_DIR}/pcre-8.45/pcre.h ${PCRE_INC_DIR}
	@cp ${OPENSOURCE_DIR}/pcre-8.45/.libs/libpcre.a ${LIB_DIR}
	@echo "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@ compile zlib  @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@"
	cd ${OPENSOURCE_DIR}/zlib-1.3.1 && ./configure && make CFLAGS="-fPIC"
	@cp ${OPENSOURCE_DIR}/zlib-1.3.1/zconf.h ${ZLIB_INC_DIR}
	@cp ${OPENSOURCE_DIR}/zlib-1.3.1/zlib.h ${ZLIB_INC_DIR}
	@cp ${OPENSOURCE_DIR}/zlib-1.3.1/libz.a ${LIB_DIR}
	@echo "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@ compile libpcap  @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@"
	cd ${OPENSOURCE_DIR}/libpcap-libpcap-1.10.4 && ./configure ${CROSSCOMP_HOST} && make
	@cp ${OPENSOURCE_DIR}/libpcap-libpcap-1.10.4/pcap.h ${PCAP_INC_DIR}
	@cp -R ${OPENSOURCE_DIR}/libpcap-libpcap-1.10.4/pcap/ ${PCAP_INC_DIR}
	@cp ${OPENSOURCE_DIR}/libpcap-libpcap-1.10.4/libpcap.a ${LIB_DIR}
	@echo "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@ compile libcap-ng  @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@"
	cd ${OPENSOURCE_DIR}/libcap-ng-0.8.5 && cp README.md README && ./autogen.sh && ./configure \
		${CROSSCOMP_HOST} ${LIBCAPNG_CONF_OPT} && make
	@cp ${OPENSOURCE_DIR}/libcap-ng-0.8.5/src/cap-ng.h ${CAPNG_INC_DIR}
	@cp ${OPENSOURCE_DIR}/libcap-ng-0.8.5/src/.libs/libcap-ng.a ${LIB_DIR}
	@echo "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@ compile libz4  @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@"
	cd ${OPENSOURCE_DIR}/lz4-1.9.4 && make CFLAGS="-fPIC"
	@cp ${OPENSOURCE_DIR}/lz4-1.9.4/lib/lz4.h ${LZ4_INC_DIR}
	@cp ${OPENSOURCE_DIR}/lz4-1.9.4/lib/liblz4.a ${LIB_DIR}
	@echo "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@ compile libnet  @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@"
	cd ${OPENSOURCE_DIR}/libnet-1.3/ && ./autogen.sh && ./configure ${CROSSCOMP_HOST} --disable-doxygen-doc && make
	@cp ${OPENSOURCE_DIR}/libnet-1.3/include/libnet.h ${LIBNET_INC_DIR}
	@cp -R ${OPENSOURCE_DIR}/libnet-1.3/include/libnet ${LIBNET_INC_DIR}
	@cp ${OPENSOURCE_DIR}/libnet-1.3/src/.libs/libnet.a ${LIB_DIR}
	@echo "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@ compile libhl  @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@"
	cd ${OPENSOURCE_DIR}/libhl-libhl-3.1/build && ./configure ${CROSSCOMP_HOST} && make
	@cp ${OPENSOURCE_DIR}/libhl-libhl-3.1/build/libhl.a ${LIB_DIR}
	@cp ${OPENSOURCE_DIR}/libhl-libhl-3.1/src/*.h ${LIBHL_INC_DIR}
	
include $(PROJECT_ROOT)/config.mk

#.c path
dirs :=$(shell find ${PROJECT_ROOT}/src -maxdepth 1 -type d)

SUBDIRS := $(dirs)
.PHONY: subdirs
subdirs:$(SUBDIRS)
	@echo $(SUBDIRS)
	@for dir in $(SUBDIRS); do \
		if [ -f $${dir}/Makefile ]; then \
			$(MAKE) -C $$dir || exit 1;\
			else \
			:; \
			fi;\
	done

.PHONY: cleansrc
cleansrc:
	@for dir in $(SUBDIRS); do \
		if [ -f $${dir}/Makefile ]; then \
			$(MAKE) -C $$dir clean || exit 1;\
			else \
			:; \
			fi;\
	done

#lib .c path
libdirs := ${PROJECT_ROOT}/lib/base \
			${PROJECT_ROOT}/lib/whitebox \
			${PROJECT_ROOT}/lib/crypto_engine \

LOCALLIBDIRS := $(libdirs)
.PHONY: locallib
locallib:$(LOCALLIBDIRS) $(BUILD)
	@for dir in $(LOCALLIBDIRS); do \
		if [ -f $${dir}/Makefile ]; then \
			$(MAKE) -C $$dir || exit 1;\
			else \
			:; \
			fi;\
	done

.PHONY: cleanlocallib
cleanlocallib:
	@for dir in $(LOCALLIBDIRS); do \
		if [ -f $${dir}/Makefile ]; then \
			$(MAKE) -C $${dir}  clean || exit 1;\
			else \
			:; \
			fi;\
	done

ifeq ($(DIRECT), 1)
vstarget: headerfile subdirs
else
vstarget: prepare_dirs opensource headerfile locallib subdirs
endif

src:subdirs

help:
	@echo "     make                        default,make all"
	@echo "     make src                    Compile the code in src dir('make' has been executed)"
	@echo "     make locallib               Compile the project's lib"
	@echo "     make opensource             Compile the open 3rd lib"
	@echo "     make clean                  clean all"
	@echo "     make cleanlocallib          clean  the project's lib"
	@echo "     make cleansrc               clean  src dir"
	@echo "     make key=value              Set the macro in the header file"
	@echo "          key list:"
	@echo "          VS_SK_RCV_MAX_LEN       soket max rec buff size(byte).          (default: VS_SK_RCV_MAX_LEN=65535)"
	@echo "          VS_RULE_MAX_SIZE        the max size of a rule(byte).          (default: VS_RULE_MAX_SIZE=1024)"
	@echo "          VS_EP_CFG_FILE_MAX_SIZE the max size of cfg file(byte).        (default: VS_EP_CFG_FILE_MAX_SIZE=512*1024)"
	@echo "          VS_EP_LOG_FILE_MAX_SIZE the max size of log file(byte).        (default: VS_EP_LOG_FILE_MAX_SIZE=2*1024*1024)"
	@echo "          VS_ED_BIN_NAME          bin name.                              (default: VS_ED_BIN_NAME=vsendpoint)"
	@echo "          VS_HIDPS_ENABLE         Whether to compile HIDPS.              (default: VS_HIDPS_ENABLE=0)"
	@echo "          VS_NIDPS_ENABLE         Whether to compile NIDPS.              (default: VS_NIDPS_ENABLE=0)"
	@echo "          VS_TLS_OPENSSL          use OPENSSL.                           (default: VS_TLS_OPENSSL=0, use mbedtls)"
	@echo "          VS_DEV_UID_USE_CFG      dev id(VIN) use cfg.                   (default: VS_DEV_UID_USE_CFG=0)"

clean:
	@rm -rf $(BUILD)
	@echo rm -rf $(BUILD)
	@$(MAKE) cleanlocallib
	@$(MAKE) cleansrc
