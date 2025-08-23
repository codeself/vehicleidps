
BINTARGET = $(VS_ED_BIN_NAME)

CUR_DIR = $(shell pwd)
CUR_DIR_BASE = $(shell basename $(CURDIR))
OBJECTS = $(patsubst %.c,%.o,$(wildcard *.c))

SUBMOD :=$(shell find ${CUR_DIR} -maxdepth 2 -type d ! -path ${CUR_DIR})

LINK_SLIBS_DIR := -L$(LIB_DIR) -L$(OBJ_DIR)
LINK_SLIBS := -laudit -lauparse -lcgroup -lhl 
LINK_SLIBS += $(TLS_LIB)
LINK_SLIBS += -lev -ljansson -lbase -lwbaes -lcryptoengine
LINK_SLIBS += -lrsnidps -lhtp 

LINK_SLIBS += -lyaml -lpcre -lz -lpcap -lcap-ng -llz4 -lnet
BUILD_TIME_WITH_TZ := $(shell date +"%Y-%m-%d %H:%M:%S %Z (UTC%:z)")

HOSTSTRING := $(shell echo "$(TARGET)" | grep -q "android" && echo "yes" || echo "no")

ifeq ($(HOSTSTRING), yes)
	DYLIBS := -lc -lm
else
	DYLIBS := -lm -lpthread -ldl
endif

LOCAL_INCLUDE_DIR := $(addprefix -I, $(shell find ${CUR_DIR} -maxdepth 1 -type d))

ifeq ($(VS_HIDPS_ENABLE),1)
	LINK_SLIBS += -lhidps
endif

ifeq ($(VS_NIDPS_ENABLE),1)
	LINK_SLIBS += -lnidps
endif

ifeq ($(DBG),1)
	CFLAGS = -Og
	LDFLAGS = -g
else
	CFLAGS = -O2
endif

CFLAGS += -DBUILD_TIME_WITH_TZ="\"$(BUILD_TIME_WITH_TZ)\""

%.o: %.c
	$(CC) -MD -MF $(CUR_DIR_BASE).d $(LOCAL_INCLUDE_DIR) $(BUILD_INCLUDE_DIR) $(CFLAGS) -c $< -o $@

$(BINTARGET): $(OBJECTS) SUBMODTG
	$(CC) $(LDFLAGS) $(OBJECTS) $(LINK_SLIBS_DIR) $(LINK_SLIBS) $(LINK_SLIBS) $(DYLIBS) -o $@
	cp $(BINTARGET) $(BIN_DIR) 

SUBMODTG: HFINSTALL
	@for dir in $(SUBMOD); do \
	if [ -f "$$dir/Makefile" ]; then \
	$(MAKE) -C $$dir || exit 1; \
	fi \
	done

#head file install
HFINSTALL:
	@cp cmdtag.h ${BUILD_INC_DIR} 
	@cp vsbase.h ${BUILD_INC_DIR} 
	@cp vs_log.h ${BUILD_INC_DIR} 
	@cp vs_libev.h ${BUILD_INC_DIR} 
	@cp vs_queue_mng.h ${BUILD_INC_DIR} 
	@cp data_process.h ${BUILD_INC_DIR} 
	@cp cfg_parse.h ${BUILD_INC_DIR} 
	@cp dev_unique_id.h ${BUILD_INC_DIR} 
	@cp data_deduplication.h ${BUILD_INC_DIR} 

clean:
	@rm -f $(BINTARGET) $(OBJECTS)
	@rm -f *.d
	$(foreach dir,$(SUBMOD),$(MAKE) -C $(dir) clean;)
