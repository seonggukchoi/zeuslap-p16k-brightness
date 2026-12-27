// ZEUSLAP P16K USB-C 밝기 제한 설정 도구 (Apple Silicon macOS)
//
// 모니터 플래시의 설정 영역 빈 칸에 16바이트 레코드 하나만 추가한다.
// 지우기 명령은 쓰지 않으며, 쓰기 보호는 잠시 풀었다가 원래 값으로 되돌린다.
#import <CommonCrypto/CommonDigest.h>
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#include <signal.h>

typedef CFTypeRef IOAVServiceRef;
extern IOAVServiceRef IOAVServiceCreateWithService(CFAllocatorRef, io_service_t);
extern IOReturn IOAVServiceReadI2C(IOAVServiceRef, uint32_t chip, uint32_t reg, void *buf, uint32_t len);
extern IOReturn IOAVServiceWriteI2C(IOAVServiceRef, uint32_t chip, uint32_t reg, void *buf, uint32_t len);

enum {
    ISP_ADDRESS = 0x4A,
    FLASH_SIZE = 1 << 20,
    CODE_SIZE = 0x90000,      // 뱅크 0~8
    READ_UNIT = 1024,
    SECTOR_SIZE = 4096,
    SETTINGS_START = 0xFB000, // 설정 섹터 두 개: 0xFB000, 0xFC000
    SETTINGS_END = 0xFD000,
    SECTOR_RECORDS = 0xFE0,   // 섹터 끝 32바이트는 섹터 상태 표시용
    RECORD_SIZE = 16,
    RECORD_ID = 0x06,
    FLAG_OFFSET = 9,
    FLAG_NO_LIMIT = 0x10,
    STATUS_PROTECTED = 0x9C,
    WP_PIN_SHARE = 0x1036,
    WP_PIN_VALUE = 0xFE26,
};

static const uint8_t EXPECTED_JEDEC[3] = {0x68, 0x40, 0x14};
static const uint16_t EXPECTED_SCALER = 0xCF2; // RTD2795T 계열
// 제한 해제 동작을 확인한 펌웨어의 코드 영역 SHA-256
static const char *EXPECTED_CODE_SHA256 =
    "a855c5d4e11f924469d1f0efb0dd1f7641891de523a3cc831d8352d266861e37";

static IOAVServiceRef service;
static bool inIsp, unprotected;
static const char *incompleteBackup;
static uint8_t flash[FLASH_SIZE], after[SECTOR_SIZE];

static void protect(void);

static void leaveIsp(void) {
    if (!inIsp) return;
    inIsp = false;
    uint8_t reset = 0x02;
    IOAVServiceWriteI2C(service, ISP_ADDRESS, 0xEE, &reset, 1); // 리셋되면서 응답이 끊기는 것이 정상
    puts("모니터를 재시작했습니다.");
}

static void fail(const char *reason) {
    printf("중단: %s\n", reason);
    if (unprotected) {
        unprotected = false;
        protect();
    }
    leaveIsp();
    if (incompleteBackup) unlink(incompleteBackup);
    exit(1);
}

static void writeReg(uint8_t reg, uint8_t value) {
    for (int i = 0; i < 4; i++) {
        if (IOAVServiceWriteI2C(service, ISP_ADDRESS, reg, &value, 1) == kIOReturnSuccess) return;
        usleep(2000);
    }
    fail("I2C 쓰기 실패");
}

static uint8_t readReg(uint8_t reg) {
    uint8_t value = 0;
    if (IOAVServiceReadI2C(service, ISP_ADDRESS, reg, &value, 1) != kIOReturnSuccess) fail("I2C 읽기 실패");
    return value;
}

static void waitEngine(void) {
    for (int i = 0; i < 200; i++) {
        if (!(readReg(0x60) & 1)) return;
        usleep(500);
    }
    fail("플래시 컨트롤러 응답 없음");
}

static uint8_t readScaler(int address) {
    writeReg(0xF4, 0x9F);
    writeReg(0xF5, address >> 8);
    writeReg(0xF4, address & 0xFF);
    return readReg(0xF5);
}

static void writeScaler(int address, uint8_t value) {
    writeReg(0xF4, 0x9F);
    writeReg(0xF5, address >> 8);
    writeReg(0xF4, address & 0xFF);
    writeReg(0xF5, value);
}

static uint8_t flashStatus(void) {
    writeReg(0x60, 0x42);
    writeReg(0x61, 0x05);
    writeReg(0x60, 0x43);
    waitEngine();
    return readReg(0x67);
}

static void waitFlash(void) {
    for (int i = 0; i < 100; i++) {
        if (!(flashStatus() & 1)) return;
        usleep(1000);
    }
    fail("플래시 작업 시간 초과");
}

static void writeFlashStatus(uint8_t value) {
    writeReg(0x62, 0x06);
    writeReg(0x60, 0x68);
    writeReg(0x61, 0x01);
    writeReg(0x64, value);
    writeReg(0x60, 0x69);
    waitEngine();
    waitFlash();
}

static void protect(void) {
    writeFlashStatus(STATUS_PROTECTED);
    writeScaler(WP_PIN_VALUE, 0);
    unprotected = false;
    uint8_t status = flashStatus();
    printf("쓰기 보호 복원: %s (상태 0x%02X)\n", status == STATUS_PROTECTED ? "정상" : "실패", status);
}

static void unprotect(void) {
    unprotected = true;
    writeScaler(WP_PIN_VALUE, 1);
    if (!(readScaler(WP_PIN_VALUE) & 1)) fail("쓰기 보호 핀을 풀지 못했습니다. 쓰지 않았습니다.");
    writeFlashStatus(0);
    if (flashStatus() & 0xFC) fail("쓰기 보호를 풀지 못했습니다. 쓰지 않았습니다.");
}

static void readFlash(int address, uint8_t *buffer) {
    writeReg(0x60, 0x46);
    writeReg(0x61, 0x03);
    writeReg(0x64, address >> 16);
    writeReg(0x65, address >> 8);
    writeReg(0x66, address);
    writeReg(0x60, 0x47);
    waitEngine();
    for (int i = 0; i < READ_UNIT; i += 256)
        if (IOAVServiceReadI2C(service, ISP_ADDRESS, 0x70, buffer + i, 256) != kIOReturnSuccess)
            fail("플래시 읽기 실패");
}

static void programRecord(int address, const uint8_t *record) {
    writeReg(0x62, 0x06);
    writeReg(0x6A, 0x03);
    writeReg(0x6B, 0x0B);
    writeReg(0x6D, 0x02);
    writeReg(0x6E, 0x05);
    writeReg(0x71, RECORD_SIZE - 1);
    writeReg(0x64, address >> 16);
    writeReg(0x65, address >> 8);
    writeReg(0x66, address);
    uint8_t control = readReg(0x6F);
    if (!(control & 0x10) || (control & 0x20)) fail("쓰기 버퍼가 준비되지 않았습니다. 쓰지 않았습니다.");
    for (int i = 0; i < RECORD_SIZE; i++) {
        uint8_t value = record[i];
        // 재전송하면 버퍼에 같은 값이 두 번 들어갈 수 있어 다시 시도하지 않는다.
        if (IOAVServiceWriteI2C(service, ISP_ADDRESS, 0x70, &value, 1) != kIOReturnSuccess)
            fail("버퍼 전송 실패. 쓰지 않았습니다.");
    }
    writeReg(0x6F, control | 0x20);
    for (int i = 0; i < 100; i++) {
        usleep(1000);
        if (!(readReg(0x6F) & 0x20)) {
            waitFlash();
            return;
        }
    }
    fail("쓰기 시간 초과");
}

static uint8_t checksum(const uint8_t *record) {
    uint8_t crc = 0;
    for (int i = 0; i < RECORD_SIZE - 1; i++) {
        crc ^= record[i];
        for (int bit = 0; bit < 8; bit++) crc = (crc & 0x80) ? (crc << 1) ^ 0x07 : crc << 1;
    }
    return crc & 0x7F;
}

static bool isKnownFirmware(void) {
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    char text[CC_SHA256_DIGEST_LENGTH * 2 + 1];
    CC_SHA256(flash, CODE_SIZE, digest);
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) snprintf(text + i * 2, 3, "%02x", digest[i]);
    return !strcmp(text, EXPECTED_CODE_SHA256);
}

static bool isBlank(const uint8_t *record) {
    for (int i = 0; i < RECORD_SIZE; i++)
        if (record[i] != 0xFF) return false;
    return true;
}

static void enterIsp(void) {
    io_iterator_t iterator;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("DCPAVServiceProxy"), &iterator)) fail("디스플레이 서비스를 찾지 못했습니다.");
    int count = 0;
    for (io_service_t entry; (entry = IOIteratorNext(iterator)); IOObjectRelease(entry)) {
        NSString *location = CFBridgingRelease(IORegistryEntryCreateCFProperty(entry, CFSTR("Location"), kCFAllocatorDefault, 0));
        if (![location isEqual:@"External"]) continue;
        service = IOAVServiceCreateWithService(kCFAllocatorDefault, entry);
        count++;
    }
    if (count != 1 || !service) fail("외부 모니터를 P16K 하나만 연결해 주세요.");
    uint8_t enable = 0x80;
    if (IOAVServiceWriteI2C(service, ISP_ADDRESS, 0x6F, &enable, 1) != kIOReturnSuccess) fail("ISP 모드에 들어가지 못했습니다.");
    inIsp = true;
    usleep(20000);
    if (!(readReg(0x6F) & 0x80)) fail("ISP 모드에 들어가지 못했습니다.");
    writeReg(0x60, 0x46);
    writeReg(0x61, 0x9F);
    writeReg(0x60, 0x47);
    waitEngine();
    uint8_t jedec[3] = {readReg(0x67), readReg(0x68), readReg(0x69)};
    writeReg(0xF4, 0x00);
    int product = readReg(0xF5) << 4;
    writeReg(0xF4, 0x0F);
    product |= readReg(0xF5) >> 4;
    if (memcmp(jedec, EXPECTED_JEDEC, 3) || product != EXPECTED_SCALER) fail("지원하는 하드웨어가 아닙니다.");
}

static void readAll(void) {
    puts("펌웨어를 읽습니다. 2분쯤 화면이 꺼집니다. 케이블을 뽑지 마세요.");
    for (int address = 0; address < FLASH_SIZE; address += READ_UNIT) readFlash(address, flash + address);
}

static void setFlag(bool unlock) {
    uint8_t status = flashStatus();
    int pinShare = readScaler(WP_PIN_SHARE) & 7;
    if (status != STATUS_PROTECTED || (pinShare != 1 && pinShare != 2) || (readScaler(WP_PIN_VALUE) & 1))
        fail("쓰기 보호 상태가 예상과 다릅니다. 쓰지 않았습니다.");
    readAll();
    if (!isKnownFirmware()) fail("확인된 펌웨어 버전이 아닙니다. 쓰지 않았습니다.");

    // 두 섹터 중 레코드가 이어지고 있는(빈 칸이 남은) 섹터를 찾는다. 하나로 정해지지 않으면 중단한다.
    int slot = -1, last = -1;
    for (int sector = SETTINGS_START; sector < SETTINGS_END; sector += SECTOR_SIZE) {
        int firstBlank = -1, lastRecord = -1;
        for (int i = sector; i < sector + SECTOR_RECORDS; i += RECORD_SIZE) {
            if (isBlank(flash + i)) {
                if (firstBlank < 0) firstBlank = i;
            } else {
                if (firstBlank >= 0) fail("설정 영역의 구조가 예상과 다릅니다. 쓰지 않았습니다.");
                if (flash[i] == RECORD_ID && checksum(flash + i) == flash[i + RECORD_SIZE - 1]) lastRecord = i;
            }
        }
        if (firstBlank <= sector) continue; // 가득 찼거나 비어 있는 섹터
        if (slot >= 0) fail("사용 중인 설정 섹터를 정하지 못했습니다. 쓰지 않았습니다.");
        slot = firstBlank;
        last = lastRecord;
    }
    if (slot < 0 || last < 0) fail("설정 레코드나 빈 칸을 찾지 못했습니다. 쓰지 않았습니다.");

    uint8_t record[RECORD_SIZE];
    memcpy(record, flash + last, RECORD_SIZE);
    if (unlock) record[FLAG_OFFSET] |= FLAG_NO_LIMIT;
    else record[FLAG_OFFSET] &= ~FLAG_NO_LIMIT;
    record[RECORD_SIZE - 1] = checksum(record);
    if (!memcmp(record, flash + last, RECORD_SIZE)) {
        puts("이미 원하는 설정입니다. 쓰지 않았습니다.");
        return;
    }

    unprotect();
    programRecord(slot, record);
    protect();

    int sector = slot & ~(SECTOR_SIZE - 1);
    memcpy(flash + slot, record, RECORD_SIZE);
    for (int i = 0; i < SECTOR_SIZE; i += READ_UNIT) readFlash(sector + i, after + i);
    if (memcmp(after, flash + sector, SECTOR_SIZE)) fail("검증 실패: 읽은 값이 예상과 다릅니다.");
    puts(unlock ? "밝기 제한을 해제했습니다." : "밝기 제한을 원래대로 되돌렸습니다.");
}

static int usage(void) {
    puts("사용법:\n"
         "  p16k-brightness backup <저장할 파일>\n"
         "  p16k-brightness unlock\n"
         "  p16k-brightness lock");
    return 2;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        setvbuf(stdout, NULL, _IOLBF, 0);
        if (argc < 2) return usage();
        bool backup = !strcmp(argv[1], "backup"), unlock = !strcmp(argv[1], "unlock");
        if (!backup && !unlock && strcmp(argv[1], "lock")) return usage();
        if (argc != (backup ? 3 : 2)) return usage();

        FILE *file = NULL;
        if (backup) {
            file = fopen(argv[2], "wbx");
            if (!file) fail("파일을 만들지 못했습니다. 이미 있는 파일은 덮어쓰지 않습니다.");
            incompleteBackup = argv[2];
        }

        // 쓰기 도중 중단되면 보호 해제 상태로 남을 수 있어 종료 신호를 무시한다.
        signal(SIGINT, SIG_IGN);
        signal(SIGTERM, SIG_IGN);
        signal(SIGHUP, SIG_IGN);

        enterIsp();
        if (backup) {
            readAll();
            if (fwrite(flash, 1, FLASH_SIZE, file) != FLASH_SIZE || fclose(file)) fail("파일 저장 실패");
            incompleteBackup = NULL;
            puts("백업을 저장했습니다.");
        } else {
            setFlag(unlock);
        }
        leaveIsp();
        return 0;
    }
}
