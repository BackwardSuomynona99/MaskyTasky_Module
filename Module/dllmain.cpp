#include "pch.h"
#include <windows.h>
#include <memory>
#include <string>
#include <vector>
#include <stdexcept>
#include <cstdio>
#include <sddl.h>
#include <stdint.h>
#include <rpc.h>

// Link required libraries automatically
#pragma comment(lib, "rpcrt4.lib")
#pragma comment(lib, "advapi32.lib")

// Export definitions for DLL
#ifdef BUILDING_DLL
#define DLL_EXPORT __declspec(dllexport)
#else
#define DLL_EXPORT __declspec(dllimport)
#endif

extern "C" {
    DLL_EXPORT BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved);
    DLL_EXPORT int CreateScheduledTask(const char* computerName, const char* taskName,
        const char* program, const char* argument,
        const char* userName, unsigned short scheduleType,
        int hour, int minute, int second, unsigned short dayBitmap);
    DLL_EXPORT int DeleteScheduledTask(const char* computerName, const char* taskName);
    DLL_EXPORT bool CheckSystemPrivileges();
}

// Enums and structures
enum REG_ERROR_CODE {
    REG_SUCCESS = 0,
    SERVER_INACCESSIBLE = 1,
    OPEN_KEY_FAIL = 2,
    ADD_KEY_FAIL = 3,
    DEL_KEY_FAIL = 4
};

enum TASK_OPERATION {
    TaskAddOperation,
    TaskDeleteOperation
};

struct Arguments {
    const char* computerName;
    TASK_OPERATION taskOperation;
    const char* taskName;
    const char* program;
    const char* argument;
    const char* userName;
    unsigned short scheduleType;
    int hour;
    int minute;
    int second;
    unsigned short dayBitmap;
};

struct DynamicInfo {
    DWORD magic;
    FILETIME ftCreate;
    FILETIME ftLastRun;
    DWORD dwTaskState;
    DWORD dwLastErrorCode;
    FILETIME ftLastSuccessfulRun;
};

struct Actions {
    short version;
    DWORD sizeOfAuthor;
    BYTE author[12];
    short magic;
    DWORD id;
    DWORD sizeOfCmd;
    wchar_t* cmd;
    DWORD sizeOfArgument;
    wchar_t* argument;
    DWORD sizeOfWorkingDirectory;
    wchar_t* workingDirectory;
    short flags;
};

struct AlignedByte {
    BYTE value;
    BYTE padding[7];
};

struct TSTIME {
    AlignedByte isLocalized;
    FILETIME time;
};

struct TimeTrigger {
    uint32_t magic;
    DWORD unknown0;
    TSTIME startBoundary;
    TSTIME endBoundary;
    TSTIME unknown1;
    DWORD repetitionIntervalSeconds;
    DWORD repetitionDurationSeconds;
    DWORD timeoutSeconds;
    DWORD mode;
    short data0;
    short data1;
    short data2;
    short pad0;
    BYTE stopTasksAtDurationEnd;
    BYTE enabled;
    short pad1;
    DWORD unknown2;
    DWORD maxDelaySeconds;
    DWORD pad2;
    uint64_t triggerId;
};

struct LogonTrigger {
    uint32_t magic;
    DWORD unknown0;
    TSTIME startBoundary;
    TSTIME endBoundary;
    DWORD delaySeconds;
    DWORD timeoutSeconds;
    DWORD repetitionIntervalSeconds;
    DWORD repetitionDurationSeconds;
    DWORD repetitionDurationSeconds2;
    DWORD stopAtDurationEnd;
    AlignedByte enabled;
    AlignedByte unknown1;
    DWORD triggerId;
    DWORD blockPadding;
    AlignedByte skipUser;
};

struct Header {
    AlignedByte version;
    TSTIME startBoundary;
    TSTIME endBoundary;
};

struct UserInfo12 {
    AlignedByte skipUser;
    AlignedByte skipSid;
    DWORD sidType;
    DWORD pad0;
    DWORD sizeOfSid;
    DWORD pad1;
    BYTE sid[12];
    DWORD pad2;
    DWORD sizeOfUsername;
    DWORD pad3;
};

struct UserInfo28 {
    AlignedByte skipUser;
    AlignedByte skipSid;
    DWORD sidType;
    DWORD pad0;
    DWORD sizeOfSid;
    DWORD pad1;
    BYTE sid[28];
    DWORD pad2;
    DWORD sizeOfUsername;
    DWORD pad3;
};

struct OptionalSettings {
    DWORD idleDurationSeconds;
    DWORD idleWaitTimeoutSeconds;
    DWORD executionTimeLimitSeconds;
    DWORD deleteExpiredTaskAfter;
    DWORD priority;
    DWORD restartOnFailureDelay;
    DWORD restartOnFailureRetries;
    GUID networkId;
    DWORD pad0;
};

struct JobBucket12 {
    DWORD flags;
    DWORD pad0;
    DWORD crc32;
    DWORD pad1;
    DWORD sizeOfAuthor;
    DWORD pad2;
    BYTE author[12];
    DWORD pad3;
    DWORD displayName;
    DWORD pad4;
    UserInfo12 userInfo;
    DWORD sizeOfOptionalSettings;
    DWORD pad5;
    OptionalSettings optionalSettings;
};

struct JobBucket28 {
    DWORD flags;
    DWORD pad0;
    DWORD crc32;
    DWORD pad1;
    DWORD sizeOfAuthor;
    DWORD pad2;
    BYTE author[12];
    DWORD pad3;
    DWORD displayName;
    DWORD pad4;
    UserInfo28 userInfo;
    DWORD sizeOfOptionalSettings;
    DWORD pad5;
    OptionalSettings optionalSettings;
};

struct Trigger12 {
    Header header;
    JobBucket12 jobBucket;
    BYTE trigger[];
};

struct Trigger28 {
    Header header;
    JobBucket28 jobBucket;
    BYTE trigger[];
};

#define GUIDSIZE 38

#define COPY_DATA(dest, src, size) \
    memcpy(dest, src, size); \
    dest += size;

class RegistryHelper {
public:
    static REG_ERROR_CODE OpenKeyHandle(HKEY* hKey, const char* computerName, ACCESS_MASK desiredAccess, const char* keyName) {
        LSTATUS lret;
        REGSAM archType = KEY_WOW64_64KEY;

        if (computerName != nullptr) {
            HKEY hRemoteRoot = nullptr;
            lret = RegConnectRegistryA(computerName, HKEY_LOCAL_MACHINE, &hRemoteRoot);
            if (lret != ERROR_SUCCESS || hRemoteRoot == nullptr) {
                return SERVER_INACCESSIBLE;
            }

            lret = RegOpenKeyExA(hRemoteRoot, keyName, 0, archType | desiredAccess, hKey);
            RegCloseKey(hRemoteRoot);
            if (lret != ERROR_SUCCESS) {
                return OPEN_KEY_FAIL;
            }
        }
        else {
            lret = RegOpenKeyExA(HKEY_LOCAL_MACHINE, keyName, 0, archType | desiredAccess, hKey);
            if (lret != ERROR_SUCCESS) {
                return OPEN_KEY_FAIL;
            }
        }

        return REG_SUCCESS;
    }

    static std::string GetProductName(const char* computerName) {
        DWORD dwRet = 0;
        DWORD type = 0;
        DWORD size = 0;
        const char* path = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\";
        HKEY key = nullptr;
        std::string result;

        try {
            REG_ERROR_CODE regRetCode = OpenKeyHandle(&key, computerName, KEY_READ, path);
            if (regRetCode != REG_SUCCESS) {
                return "";
            }

            dwRet = RegQueryValueExA(key, "ProductName", nullptr, &type, nullptr, &size);
            if (dwRet != ERROR_SUCCESS) {
                RegCloseKey(key);
                return "";
            }

            if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ) {
                size += 2;
            }

            std::vector<char> valueData(size);
            dwRet = RegQueryValueExA(key, "ProductName", nullptr, &type, (LPBYTE)valueData.data(), &size);
            if (dwRet == ERROR_SUCCESS) {
                result = valueData.data();
            }

            RegCloseKey(key);
        }
        catch (...) {
            if (key) {
                RegCloseKey(key);
            }
        }

        return result;
    }

    static std::string GetExistingTaskGuid(const char* computerName, const char* taskName) {
        DWORD dwRet = 0;
        DWORD type = 0;
        DWORD size = 0;
        std::string treePath = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree\\";
        std::string treeKey = treePath + taskName;
        HKEY key = nullptr;
        std::string result;

        try {
            REG_ERROR_CODE regRetCode = OpenKeyHandle(&key, computerName, KEY_READ, treeKey.c_str());
            if (regRetCode != REG_SUCCESS) {
                return "";
            }

            dwRet = RegQueryValueExA(key, "Id", nullptr, &type, nullptr, &size);
            if (dwRet != ERROR_SUCCESS) {
                RegCloseKey(key);
                return "";
            }

            if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ) {
                size += 2;
            }

            std::vector<char> valueData(size);
            dwRet = RegQueryValueExA(key, "Id", nullptr, &type, (LPBYTE)valueData.data(), &size);
            if (dwRet == ERROR_SUCCESS) {
                result = valueData.data();
            }

            RegCloseKey(key);
        }
        catch (...) {
            if (key) {
                RegCloseKey(key);
            }
        }

        return result;
    }

    static REG_ERROR_CODE DeleteKey(const char* computerName, const char* keyName) {
        bool deleteFromRoot = false;
        DWORD lastSlashOffset = 0;
        const char* lastSlash = strrchr(keyName, '\\');

        if (lastSlash == nullptr) {
            deleteFromRoot = true;
        }
        else {
            lastSlashOffset = (DWORD)(lastSlash - keyName);
        }

        char ParentKeyName[256] = { 0 };
        char ChildKeyName[256] = { 0 };

        if (deleteFromRoot) {
            strncpy_s(ChildKeyName, 256, keyName, strlen(keyName));
        }
        else {
            strncpy_s(ParentKeyName, 256, keyName, lastSlashOffset);
            strncpy_s(ChildKeyName, 256, lastSlash + 1, strlen(keyName) - lastSlashOffset - 1);
        }

        HKEY hParentKey = nullptr;
        REG_ERROR_CODE regRetCode = OpenKeyHandle(&hParentKey, computerName, DELETE | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, ParentKeyName);
        if (regRetCode != REG_SUCCESS) {
            return regRetCode;
        }

        LSTATUS lret = RegDeleteTreeA(hParentKey, ChildKeyName);
        RegCloseKey(hParentKey);

        if (lret != ERROR_SUCCESS) {
            return DEL_KEY_FAIL;
        }

        return REG_SUCCESS;
    }

    static REG_ERROR_CODE AddKey(const char* computerName, const char* keyName) {
        HKEY hHiveRoot = nullptr;
        REG_ERROR_CODE regRetCode = OpenKeyHandle(&hHiveRoot, computerName, KEY_CREATE_SUB_KEY, nullptr);
        if (regRetCode != REG_SUCCESS) {
            return OPEN_KEY_FAIL;
        }

        HKEY hNewKey;
        DWORD dwDisposition;
        LSTATUS lret = RegCreateKeyExA(hHiveRoot, keyName, 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, nullptr, &hNewKey, &dwDisposition);

        if (hHiveRoot != HKEY_LOCAL_MACHINE) {
            RegCloseKey(hHiveRoot);
        }

        if (lret != ERROR_SUCCESS) {
            return ADD_KEY_FAIL;
        }

        RegCloseKey(hNewKey);
        return REG_SUCCESS;
    }

    static void AddValue(HKEY hKey, const char* computerName, const char* keyName, const char* valueName, DWORD dwRegType, DWORD dataLength, LPBYTE bdata, bool overwrite) {
        LSTATUS lret = RegQueryValueExA(hKey, valueName, nullptr, nullptr, nullptr, nullptr);

        if (lret == ERROR_SUCCESS && !overwrite) {
            return;
        }

        RegSetValueExA(hKey, valueName, 0, dwRegType, bdata, dataLength);
    }
};

class TaskScheduler {
private:
    static std::string GenerateGUID() {
        GUID uuid = { 0 };
        RPC_CSTR szRPCGuid = nullptr;
        std::string result;

        if (UuidCreate(&uuid) == RPC_S_OK && UuidToStringA(&uuid, &szRPCGuid) == RPC_S_OK && szRPCGuid) {
            result = "{" + std::string((char*)szRPCGuid) + "}";
            RpcStringFreeA(&szRPCGuid);

            // Convert to uppercase
            for (auto& c : result) {
                c = static_cast<char>(toupper(c));
            }
        }

        return result;
    }

public:
    static int DeleteScheduleTask(const char* computerName, const char* taskName) {
        std::string plain = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Plain\\";
        std::string task = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks\\";
        std::string tree = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree\\";
        std::string treeKey = tree + taskName;

        HKEY hKeyTree = nullptr;
        REG_ERROR_CODE regRetCode = RegistryHelper::OpenKeyHandle(&hKeyTree, computerName, KEY_QUERY_VALUE, treeKey.c_str());

        if (regRetCode == SERVER_INACCESSIBLE) {
            return -1;
        }
        if (regRetCode == OPEN_KEY_FAIL) {
            return -1;
        }

        RegCloseKey(hKeyTree);

        std::string fullGuid = RegistryHelper::GetExistingTaskGuid(computerName, taskName);
        regRetCode = RegistryHelper::DeleteKey(computerName, treeKey.c_str());

        if (!fullGuid.empty()) {
            std::string plainKey = plain + fullGuid;
            std::string taskKey = task + fullGuid;
            RegistryHelper::DeleteKey(computerName, plainKey.c_str());
            RegistryHelper::DeleteKey(computerName, taskKey.c_str());
        }

        return 0;
    }

    static int AddScheduleTask(const char* computerName, const char* taskName, const char* cmd, const char* argument, const char* userName, unsigned short scheduleType, int hour, int minute, int second, unsigned short dayBitmap) {
        try {
            unsigned char author[] = { 0x41, 0x00, 0x75, 0x00, 0x74, 0x00, 0x68, 0x00, 0x6f, 0x00, 0x72, 0x00 };
            std::string taskPath = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\";
            std::string tree = "Tree\\";
            std::string plain = "Plain\\";
            std::string task = "Tasks\\";

            int sizeOfAuthor = sizeof(author) / sizeof(author[0]);
            std::string uriPath = "\\" + std::string(taskName);
            std::string treeKey = taskPath + tree + taskName;

            PSID targetSid = nullptr;
            DWORD domainSize = 0, sizeOfSid = 0;
            LPSTR domainName = nullptr;
            bool userFound = false;
            SID_NAME_USE peUse = (SID_NAME_USE)0;
            FILETIME emptyTime = { 0 };
            AlignedByte empty = { 0 };
            TSTIME emptyTstime = { empty, emptyTime };
            FILETIME ft;
            SYSTEMTIME st;
            char dateString[20];
            const char* workingDirectory = "";
            LONGLONG index = 3;
            wchar_t cmd_w[256] = { 0 };
            wchar_t argument_w[256] = { 0 };
            wchar_t workingDirectory_w[256] = { 0 };
            int sizeOfCmd = static_cast<int>(strlen(cmd));
            int sizeOfArgument = static_cast<int>(strlen(argument));
            int sizeOfWorkingDirectory = static_cast<int>(strlen(workingDirectory));

            // Auto-managed memory using smart pointers
            std::unique_ptr<Actions> action = std::make_unique<Actions>();
            std::unique_ptr<BYTE[]> actionRaw;

            DynamicInfo dynamicInfo = { 0 };
            SYSTEMTIME startBoundary = { 0 };
            FILETIME ftStartBoundary;
            TSTIME tsStartBoundary;
            PSECURITY_DESCRIPTOR pSd = nullptr;
            ULONG sdLength;
            HKEY hKeyTree = nullptr;
            HKEY hKeyTask = nullptr;
            Header header = { 0 };
            std::unique_ptr<Trigger12> trigger12;
            std::unique_ptr<Trigger28> trigger28;
            JobBucket12 jobBucket12 = { 0 };
            UserInfo12 userInfo12 = { 0 };
            JobBucket28 jobBucket28 = { 0 };
            UserInfo28 userInfo28 = { 0 };
            OptionalSettings optionalSettings = { 0 };
            TimeTrigger timeTrigger = { 0 };
            LogonTrigger logonTrigger = { 0 };
            AlignedByte version = { 0 }, localized = { 0 }, skipUser = { 0 }, skipSid = { 0 }, enable = { 0 };

            // Initialize empty structures
            memset(empty.padding, 0, 7);
            memset(localized.padding, 0, 7);
            memset(skipUser.padding, 0x48, 7);
            memset(skipSid.padding, 0x48, 7);

            // Convert strings to wide char
            MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, cmd, -1, cmd_w, sizeOfCmd + 1);
            MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, argument, -1, argument_w, sizeOfArgument + 1);
            MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, workingDirectory, -1, workingDirectory_w, sizeOfWorkingDirectory + 1);
            sizeOfCmd = sizeOfCmd * 2;
            sizeOfArgument = sizeOfArgument * 2;
            sizeOfWorkingDirectory = sizeOfWorkingDirectory * 2;

            // Setup start boundary
            startBoundary.wYear = 1992;
            startBoundary.wMonth = 5;
            startBoundary.wDay = 1;
            startBoundary.wHour = static_cast<WORD>(hour);
            startBoundary.wMinute = static_cast<WORD>(minute);
            startBoundary.wSecond = 0;
            startBoundary.wMilliseconds = 0;
            SystemTimeToFileTime(&startBoundary, &ftStartBoundary);
            localized.value = 1;
            tsStartBoundary.isLocalized = localized;
            tsStartBoundary.time = ftStartBoundary;

            // Get Windows version
            std::string productName = RegistryHelper::GetProductName(computerName);
            if (productName.empty()) {
                return -1;
            }
            bool legacyActionVersion = (productName.find("2016") != std::string::npos);

            // Look up user account
            userFound = LookupAccountNameA(nullptr, userName, targetSid, &sizeOfSid, domainName, &domainSize, &peUse);
            if (!userFound && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
                targetSid = (PSID)malloc(sizeOfSid);
                domainName = (LPSTR)malloc(domainSize * sizeof(CHAR) + 1);
                if (!targetSid || !domainName) {
                    if (targetSid) free(targetSid);
                    if (domainName) free(domainName);
                    return -1;
                }

                userFound = LookupAccountNameA(nullptr, userName, targetSid, &sizeOfSid, domainName, &domainSize, &peUse);
                free(domainName);
            }

            if (!userFound) {
                if (targetSid) free(targetSid);
                return -1;
            }

            // Auto cleanup for targetSid
            std::unique_ptr<void, decltype(&free)> sidPtr(targetSid, &free);

            // Get existing GUID or generate new GUID
            std::string fullGuid = RegistryHelper::GetExistingTaskGuid(computerName, taskName);
            if (fullGuid.empty()) {
                fullGuid = GenerateGUID();
                if (fullGuid.empty()) {
                    return -1;
                }
            }

            // Update GUID paths
            std::string plainKey = taskPath + plain + fullGuid;
            std::string taskKey = taskPath + task + fullGuid;

            // Initialize Actions
            action->version = legacyActionVersion ? 0x2 : 0x3;
            action->sizeOfAuthor = sizeOfAuthor;
            memcpy(action->author, author, action->sizeOfAuthor);
            action->magic = 0x6666;
            action->id = 0;
            action->sizeOfCmd = sizeOfCmd;
            action->cmd = cmd_w;
            action->sizeOfArgument = sizeOfArgument;
            action->argument = argument_w;
            action->sizeOfWorkingDirectory = sizeOfWorkingDirectory;
            action->workingDirectory = workingDirectory_w;
            action->flags = 0;

            DWORD totalActionSize = sizeof(short) + sizeof(DWORD) + sizeOfAuthor + sizeof(short) + sizeof(DWORD) + sizeof(DWORD) + sizeOfCmd + sizeof(DWORD) + sizeOfArgument + sizeof(DWORD) + sizeOfWorkingDirectory + sizeof(short);
            actionRaw = std::make_unique<BYTE[]>(totalActionSize);
            BYTE* ptr = actionRaw.get();
            COPY_DATA(ptr, &action->version, sizeof(short));
            COPY_DATA(ptr, &action->sizeOfAuthor, sizeof(DWORD));
            COPY_DATA(ptr, action->author, action->sizeOfAuthor);
            COPY_DATA(ptr, &action->magic, sizeof(short));
            COPY_DATA(ptr, &action->id, sizeof(DWORD));
            COPY_DATA(ptr, &action->sizeOfCmd, sizeof(DWORD));
            COPY_DATA(ptr, action->cmd, sizeOfCmd);
            COPY_DATA(ptr, &action->sizeOfArgument, sizeof(DWORD));
            COPY_DATA(ptr, action->argument, sizeOfArgument);
            COPY_DATA(ptr, &action->sizeOfWorkingDirectory, sizeof(DWORD));
            COPY_DATA(ptr, action->workingDirectory, sizeOfWorkingDirectory);
            COPY_DATA(ptr, &action->flags, sizeof(short));

            // Initialize DynamicInfo
            GetLocalTime(&st);
            SystemTimeToFileTime(&st, &ft);
            dynamicInfo.magic = 0x3;
            dynamicInfo.ftCreate = ft;
            dynamicInfo.ftLastRun = emptyTime;
            dynamicInfo.dwTaskState = 0;
            dynamicInfo.dwLastErrorCode = 0;
            dynamicInfo.ftLastSuccessfulRun = emptyTime;

            // Initialize Date
            sprintf_s(dateString, "%04d-%02d-%02dT%02d:%02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);

            // Initialize UserInfo
            skipUser.value = 0;
            skipSid.value = 0;
            if (sizeOfSid == 12) {
                userInfo12.skipUser = skipUser;
                userInfo12.skipSid = skipSid;
                userInfo12.sidType = 0x1;
                userInfo12.pad0 = 0x48484848;
                userInfo12.sizeOfSid = sizeOfSid;
                userInfo12.pad1 = 0x48484848;
                memcpy(userInfo12.sid, targetSid, sizeOfSid);
                userInfo12.pad2 = 0x48484848;
                userInfo12.sizeOfUsername = 0;
                userInfo12.pad3 = 0x48484848;
            }
            else {
                userInfo28.skipUser = skipUser;
                userInfo28.skipSid = skipSid;
                userInfo28.sidType = 0x1;
                userInfo28.pad0 = 0x48484848;
                userInfo28.sizeOfSid = sizeOfSid;
                userInfo28.pad1 = 0x48484848;
                memcpy(userInfo28.sid, targetSid, sizeOfSid);
                userInfo28.pad2 = 0x48484848;
                userInfo28.sizeOfUsername = 0;
                userInfo28.pad3 = 0x48484848;
            }

            // Initialize OptionalSettings
            optionalSettings.idleDurationSeconds = 0x258;
            optionalSettings.idleWaitTimeoutSeconds = 0xe10;
            optionalSettings.executionTimeLimitSeconds = 0x3f480;
            optionalSettings.deleteExpiredTaskAfter = 0xffffffff;
            optionalSettings.priority = 0x7;
            optionalSettings.restartOnFailureDelay = 0;
            optionalSettings.restartOnFailureRetries = 0;
            GUID emptyNetworkId;
            memset(&emptyNetworkId, 0, sizeof(GUID));
            optionalSettings.networkId = emptyNetworkId;
            optionalSettings.pad0 = 0x48484848;

            // Initialize Header
            version.value = 0x17;
            header.version = version;

            // Initialize Trigger based on schedule type
            if (scheduleType == 3) {
                trigger12 = std::make_unique<Trigger12>();
                trigger28 = std::make_unique<Trigger28>();
                // Initialize logon trigger
                logonTrigger.magic = 0xaaaa;
                logonTrigger.unknown0 = 0;
                logonTrigger.startBoundary = emptyTstime;
                logonTrigger.endBoundary = emptyTstime;
                logonTrigger.delaySeconds = 0;
                logonTrigger.timeoutSeconds = 0xffffffff;
                logonTrigger.repetitionIntervalSeconds = 0;
                logonTrigger.repetitionDurationSeconds = 0;
                logonTrigger.repetitionDurationSeconds2 = 0;
                logonTrigger.stopAtDurationEnd = 0;
                enable.value = 1;
                logonTrigger.enabled = enable;
                logonTrigger.unknown1 = empty;
                logonTrigger.triggerId = 0;
                logonTrigger.blockPadding = 0x48484848;
                skipUser.value = 1;
                logonTrigger.skipUser = skipUser;
            }
            else {
                trigger12 = std::make_unique<Trigger12>();
                trigger28 = std::make_unique<Trigger28>();
                // Initialize time trigger
                timeTrigger.magic = 0xdddd;
                timeTrigger.unknown0 = 0;
                timeTrigger.endBoundary = emptyTstime;
                timeTrigger.unknown1 = emptyTstime;
                if (scheduleType == 0) {
                    tsStartBoundary.time = ft;
                    timeTrigger.repetitionIntervalSeconds = second;
                }
                else {
                    timeTrigger.repetitionIntervalSeconds = 0;
                }
                timeTrigger.startBoundary = tsStartBoundary;
                timeTrigger.repetitionDurationSeconds = 0;
                timeTrigger.timeoutSeconds = 0xffffffff;

                if (scheduleType == 0) {
                    timeTrigger.mode = 0;
                    timeTrigger.data1 = 0;
                }
                else if (scheduleType == 1) {
                    timeTrigger.mode = 1;
                    timeTrigger.data1 = 0;
                }
                else if (scheduleType == 2) {
                    timeTrigger.mode = 2;
                    timeTrigger.data1 = dayBitmap;
                }
                timeTrigger.data0 = 1;
                timeTrigger.data2 = 0;
                timeTrigger.pad0 = 0;
                timeTrigger.stopTasksAtDurationEnd = 0;
                timeTrigger.enabled = 1;
                timeTrigger.pad1 = 0;
                timeTrigger.unknown2 = 1;
                timeTrigger.maxDelaySeconds = 0;
                timeTrigger.pad2 = 0;
                timeTrigger.triggerId = 0x4848484800000000;
            }

            // Initialize job buckets based on SID size
            if (sizeOfSid == 12) {
                jobBucket12.flags = 0x42412108;
                jobBucket12.pad0 = 0x48484848;
                jobBucket12.crc32 = 0;
                jobBucket12.pad1 = 0x48484848;
                jobBucket12.sizeOfAuthor = 0xe;
                jobBucket12.pad2 = 0x48484848;
                memcpy(jobBucket12.author, author, 12);
                jobBucket12.pad3 = 0x48480000;
                jobBucket12.displayName = 0;
                jobBucket12.pad4 = 0x48484848;
                jobBucket12.userInfo = userInfo12;
                jobBucket12.sizeOfOptionalSettings = 0x2c;
                jobBucket12.pad5 = 0x48484848;
                jobBucket12.optionalSettings = optionalSettings;

                trigger12->header = header;
                trigger12->jobBucket = jobBucket12;
            }
            else {
                jobBucket28.flags = 0x42412108;
                jobBucket28.pad0 = 0x48484848;
                jobBucket28.crc32 = 0;
                jobBucket28.pad1 = 0x48484848;
                jobBucket28.sizeOfAuthor = 0xe;
                jobBucket28.pad2 = 0x48484848;
                memcpy(jobBucket28.author, author, 12);
                jobBucket28.pad3 = 0x48480000;
                jobBucket28.displayName = 0;
                jobBucket28.pad4 = 0x48484848;
                jobBucket28.userInfo = userInfo28;
                jobBucket28.sizeOfOptionalSettings = 0x2c;
                jobBucket28.pad5 = 0x48484848;
                jobBucket28.optionalSettings = optionalSettings;

                trigger28->header = header;
                trigger28->jobBucket = jobBucket28;
            }

            // Initialize security descriptor
            ConvertStringSecurityDescriptorToSecurityDescriptorA("O:BAG:SYD:", 1, &pSd, &sdLength);
            std::unique_ptr<void, decltype(&LocalFree)> sdPtr(pSd, &LocalFree);

            // Create scheduled task subkeys
            REG_ERROR_CODE regRetCode = RegistryHelper::AddKey(computerName, plainKey.c_str());
            if (regRetCode != REG_SUCCESS) {
                return -1;
            }
            regRetCode = RegistryHelper::AddKey(computerName, treeKey.c_str());
            if (regRetCode != REG_SUCCESS) {
                return -1;
            }
            regRetCode = RegistryHelper::AddKey(computerName, taskKey.c_str());
            if (regRetCode != REG_SUCCESS) {
                return -1;
            }

            REG_ERROR_CODE treeRegRetCode = RegistryHelper::OpenKeyHandle(&hKeyTree, computerName, KEY_QUERY_VALUE | KEY_SET_VALUE, treeKey.c_str());
            REG_ERROR_CODE taskRegRetCode = RegistryHelper::OpenKeyHandle(&hKeyTask, computerName, KEY_QUERY_VALUE | KEY_SET_VALUE, taskKey.c_str());

            if (treeRegRetCode != REG_SUCCESS || taskRegRetCode != REG_SUCCESS) {
                if (hKeyTree) RegCloseKey(hKeyTree);
                if (hKeyTask) RegCloseKey(hKeyTask);
                return -1;
            }

            // Auto-close registry keys
            std::unique_ptr<std::remove_pointer<HKEY>::type, decltype(&RegCloseKey)> treeKeyPtr(hKeyTree, &RegCloseKey);
            std::unique_ptr<std::remove_pointer<HKEY>::type, decltype(&RegCloseKey)> taskKeyPtr(hKeyTask, &RegCloseKey);

            // Add values for task tree
            RegistryHelper::AddValue(hKeyTree, computerName, treeKey.c_str(), "Index", 0x4, 4, (LPBYTE)&index, false);
            RegistryHelper::AddValue(hKeyTree, computerName, treeKey.c_str(), "Id", 0x1, static_cast<DWORD>(fullGuid.length() + 1), (LPBYTE)fullGuid.c_str(), false);
            RegistryHelper::AddValue(hKeyTree, computerName, treeKey.c_str(), "SD", REG_BINARY, sdLength, (LPBYTE)pSd, false);

            // Add values for Task GUID
            RegistryHelper::AddValue(hKeyTask, computerName, taskKey.c_str(), "Author", 0x1, static_cast<DWORD>(strlen(userName) + 1), (LPBYTE)userName, false);
            RegistryHelper::AddValue(hKeyTask, computerName, taskKey.c_str(), "Path", 0x1, static_cast<DWORD>(uriPath.length() + 1), (LPBYTE)uriPath.c_str(), false);
            RegistryHelper::AddValue(hKeyTask, computerName, taskKey.c_str(), "URI", 0x1, static_cast<DWORD>(uriPath.length() + 1), (LPBYTE)uriPath.c_str(), false);
            RegistryHelper::AddValue(hKeyTask, computerName, taskKey.c_str(), "Date", 0x1, static_cast<DWORD>(strlen(dateString) + 1), (LPBYTE)dateString, false);

            if (legacyActionVersion) {
                RegistryHelper::AddValue(hKeyTask, computerName, taskKey.c_str(), "Actions", REG_BINARY, totalActionSize - 2, (LPBYTE)actionRaw.get(), true);
            }
            else {
                RegistryHelper::AddValue(hKeyTask, computerName, taskKey.c_str(), "Actions", REG_BINARY, totalActionSize, (LPBYTE)actionRaw.get(), true);
            }

            RegistryHelper::AddValue(hKeyTask, computerName, taskKey.c_str(), "DynamicInfo", REG_BINARY, sizeof(DynamicInfo), (LPBYTE)&dynamicInfo, false);

            if (sizeOfSid == 12) {
                if (scheduleType == 3) {
                    auto triggerData = std::make_unique<BYTE[]>(sizeof(Trigger12) + sizeof(LogonTrigger));
                    memcpy(triggerData.get(), trigger12.get(), sizeof(Trigger12));
                    memcpy(triggerData.get() + sizeof(Trigger12), &logonTrigger, sizeof(LogonTrigger));
                    RegistryHelper::AddValue(hKeyTask, computerName, taskKey.c_str(), "Triggers", REG_BINARY, sizeof(Trigger12) + sizeof(LogonTrigger), triggerData.get(), true);
                }
                else {
                    auto triggerData = std::make_unique<BYTE[]>(sizeof(Trigger12) + sizeof(TimeTrigger));
                    memcpy(triggerData.get(), trigger12.get(), sizeof(Trigger12));
                    memcpy(triggerData.get() + sizeof(Trigger12), &timeTrigger, sizeof(TimeTrigger));
                    RegistryHelper::AddValue(hKeyTask, computerName, taskKey.c_str(), "Triggers", REG_BINARY, sizeof(Trigger12) + sizeof(TimeTrigger), triggerData.get(), true);
                }
            }
            else {
                if (scheduleType == 3) {
                    auto triggerData = std::make_unique<BYTE[]>(sizeof(Trigger28) + sizeof(LogonTrigger));
                    memcpy(triggerData.get(), trigger28.get(), sizeof(Trigger28));
                    memcpy(triggerData.get() + sizeof(Trigger28), &logonTrigger, sizeof(LogonTrigger));
                    RegistryHelper::AddValue(hKeyTask, computerName, taskKey.c_str(), "Triggers", REG_BINARY, sizeof(Trigger28) + sizeof(LogonTrigger), triggerData.get(), true);
                }
                else {
                    auto triggerData = std::make_unique<BYTE[]>(sizeof(Trigger28) + sizeof(TimeTrigger));
                    memcpy(triggerData.get(), trigger28.get(), sizeof(Trigger28));
                    memcpy(triggerData.get() + sizeof(Trigger28), &timeTrigger, sizeof(TimeTrigger));
                    RegistryHelper::AddValue(hKeyTask, computerName, taskKey.c_str(), "Triggers", REG_BINARY, sizeof(Trigger28) + sizeof(TimeTrigger), triggerData.get(), true);
                }
            }

            return 0;
        }
        catch (const std::exception&) {
            return -1;
        }
    }
};

// DLL Entry Point
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    switch (fdwReason) {
    case DLL_PROCESS_ATTACH:
        break;
    case DLL_THREAD_ATTACH:
        break;
    case DLL_THREAD_DETACH:
        break;
    case DLL_PROCESS_DETACH:
        break;
    }
    return TRUE;
}

// Exported Functions
bool CheckSystemPrivileges() {
    HANDLE hToken = nullptr;
    UCHAR bTokenUser[sizeof(TOKEN_USER) + 8 + 4 * SID_MAX_SUB_AUTHORITIES];
    PTOKEN_USER pTokenUser = (PTOKEN_USER)bTokenUser;
    ULONG cbTokenUser;
    SID_IDENTIFIER_AUTHORITY siaNT = SECURITY_NT_AUTHORITY;
    PSID pSystemSid;
    bool bSystem = false;

    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        if (GetTokenInformation(hToken, TokenUser, pTokenUser, sizeof(bTokenUser), &cbTokenUser)) {
            if (AllocateAndInitializeSid(&siaNT, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &pSystemSid)) {
                bSystem = EqualSid(pTokenUser->User.Sid, pSystemSid) ? true : false;
                FreeSid(pSystemSid);
            }
        }
        CloseHandle(hToken);
    }

    return bSystem;
}

extern "C" int CreateScheduledTask(const char* computerName, const char* taskName, const char* program, const char* argument, const char* userName, unsigned short scheduleType, int hour, int minute, int second, unsigned short dayBitmap) {
    return TaskScheduler::AddScheduleTask(computerName, taskName, program, argument, userName, scheduleType, hour, minute, second, dayBitmap);
}

extern "C" int DeleteScheduledTask(const char* computerName, const char* taskName) {
    return TaskScheduler::DeleteScheduleTask(computerName, taskName);
}
