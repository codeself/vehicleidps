#ifndef _DETECT_DOIP_H_
#define _DETECT_DOIP_H_
void DetectDoipRegister(void);

typedef struct DetectDoipRangeData_ {
    uint16_t dsize;
    uint16_t dsize2;
    uint8_t mode;
} DetectDoipRangeData;

typedef struct DetectDoipVer_ {
    uint8_t enable;
} DetectDoipVer;

#endif
