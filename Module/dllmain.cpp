
#include "pch.h"


#define MASKYTASKY_EXPORTS
#include "MaskyTasky.h"
#include <windows.h>
#include <stdbool.h>
#include <stdio.h>
#include <sddl.h>
#include <stdint.h>
#include <string>
#include <vector>
#include <memory>
#include <algorithm>
#include <sstream>
#include <iomanip>
#include <cstring>
#include <cctype>
#include <rpc.h>

#pragma comment(lib, "Rpcrt4.lib")
#pragma comment(lib, "Advapi32.lib")

namespace MASKYTASKY {

    // Enumerations
    enum class RegErrorCode {
        Success = 0,
        ServerInaccessible = 1,
        OpenKeyFail = 2,
        AddKeyFail = 3,
        DelKeyFail = 4
    };

    enum class TaskOperation {
        Add,
        Delete
    };

    // Data structures
    struct Arguments {
        std::string computerName;
        TaskOperation taskOperation;
        std::string taskName;
        std::string program;
        std::string argument;
        std::string userName;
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

    // Constants
    constexpr int GUIDSIZE = 38;
    const char* DAYS[] = { "sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday" };
    const char* SCHEDULETYPES[] = { "second", "daily", "weekly", "logon" };

    // Helper class for registry operations
    class RegistryManager {
    private:
        static std::string toLowerCase(const std::string& str) {
            std::string result = str;
            std::transform(result.begin(), result.end(), result.begin(), ::tolower);
            return result;
        }

    public:
        static RegErrorCode OpenKeyHandle(HKEY* hKey, const std::string& computerName,
            ACCESS_MASK desiredAccess, const std::string& keyName) {
            LSTATUS lret;
            REGSAM archType = KEY_WOW64_64KEY;
            const char* computerNamePtr = computerName.empty() ? nullptr : computerName.c_str();

            if (!computerName.empty()) {
                HKEY hRemoteRoot = NULL;
                lret = RegConnectRegistryA(computerNamePtr, HKEY_LOCAL_MACHINE, &hRemoteRoot);
                if (lret != ERROR_SUCCESS || hRemoteRoot == NULL) {
                    printf("[-] Failed to connect to '%s\\HKLM' [error %d].\n", computerName.c_str(), lret);
                    return RegErrorCode::ServerInaccessible;
                }
                lret = RegOpenKeyExA(hRemoteRoot, keyName.c_str(), 0, archType | desiredAccess, hKey);
                RegCloseKey(hRemoteRoot);
                if (lret != ERROR_SUCCESS)
                    return RegErrorCode::OpenKeyFail;
            }
            else {
                lret = RegOpenKeyExA(HKEY_LOCAL_MACHINE, keyName.c_str(), 0, archType | desiredAccess, hKey);
                if (lret != ERROR_SUCCESS)
                    return RegErrorCode::OpenKeyFail;
            }

            return RegErrorCode::Success;
        }

        static RegErrorCode DeleteKey(const std::string& computerName, const std::string& keyName) {
            size_t lastSlashPos = keyName.rfind('\\');
            std::string parentKeyName;
            std::string childKeyName;

            if (lastSlashPos == std::string::npos) {
                childKeyName = keyName;
            }
            else {
                parentKeyName = keyName.substr(0, lastSlashPos);
                childKeyName = keyName.substr(lastSlashPos + 1);
            }

            HKEY hParentKey = NULL;
            RegErrorCode regRetCode = OpenKeyHandle(&hParentKey, computerName,
                DELETE | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE,
                parentKeyName);
            if (regRetCode != RegErrorCode::Success)
                return regRetCode;

            LSTATUS lret = RegDeleteTreeA(hParentKey, childKeyName.c_str());
            RegCloseKey(hParentKey);

            if (lret != ERROR_SUCCESS) {
                printf("[-] Failed to delete key 'HKLM\\%s' [error %d].\n", keyName.c_str(), lret);
                return RegErrorCode::DelKeyFail;
            }

            printf("Deleted key 'HKLM\\%s'.\n", keyName.c_str());
            return RegErrorCode::Success;
        }

        static RegErrorCode AddKey(const std::string& computerName, const std::string& keyName) {
            HKEY hHiveRoot = NULL;
            RegErrorCode regRetCode = OpenKeyHandle(&hHiveRoot, computerName, KEY_CREATE_SUB_KEY, "");
            if (regRetCode != RegErrorCode::Success) {
                printf("[-] Failed to get key handle for HKLM.\n");
                return RegErrorCode::OpenKeyFail;
            }

            HKEY hNewKey;
            DWORD dwDisposition;
            LSTATUS lret = RegCreateKeyExA(hHiveRoot, keyName.c_str(), 0, NULL,
                REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS,
                NULL, &hNewKey, &dwDisposition);

            if (hHiveRoot != HKEY_LOCAL_MACHINE)
                RegCloseKey(hHiveRoot);

            if (lret != ERROR_SUCCESS) {
                printf("[-] Failed to create key 'HKLM\\%s' [error %d].\n", keyName.c_str(), lret);
                return RegErrorCode::AddKeyFail;
            }

            RegCloseKey(hNewKey);

            if (dwDisposition == REG_OPENED_EXISTING_KEY) {
                printf("Identified existing key 'HKLM\\%s'.\n", keyName.c_str());
            }
            else {
                printf("Created key 'HKLM\\%s'.\n", keyName.c_str());
            }

            return RegErrorCode::Success;
        }

        static void AddValue(HKEY hKey, const std::string& computerName, const std::string& keyName,
            const std::string& valueName, DWORD dwRegType, DWORD dataLength,
            const BYTE* bdata, bool overwrite) {
            LSTATUS lret = RegQueryValueExA(hKey, valueName.c_str(), NULL, NULL, NULL, NULL);

            const char* successOp = (lret == ERROR_SUCCESS) ? "Overwrote" : "Added";
            const char* failOp = (lret == ERROR_SUCCESS) ? "overwrite" : "add";
            const char* prep = (lret == ERROR_SUCCESS) ? "in" : "to";

            if (lret == ERROR_SUCCESS && !overwrite)
                return;

            lret = RegSetValueExA(hKey, valueName.c_str(), 0, dwRegType, bdata, dataLength);

            if (lret != ERROR_SUCCESS) {
                printf("[-] Failed to %s value '%s' %s 'HKLM\\%s' [error %d].\n",
                    failOp, valueName.c_str(), prep, keyName.c_str(), lret);
                return;
            }

            printf("%s value '%s' %s 'HKLM\\%s'\n", successOp, valueName.c_str(), prep, keyName.c_str());
        }
    };

    // Task management class
    class TaskManager {
    private:
        static std::string GetProductName(const std::string& computerName) {
            DWORD dwRet = 0;
            DWORD type = 0;
            DWORD size = 0;
            std::string path = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\";
            HKEY key = NULL;
            char* valueData = nullptr;

            RegErrorCode regRetCode = RegistryManager::OpenKeyHandle(&key, computerName, KEY_READ, path);
            if (regRetCode != RegErrorCode::Success)
                return "";

            dwRet = RegQueryValueExA(key, "ProductName", NULL, &type, NULL, &size);
            if (dwRet != ERROR_SUCCESS) {
                printf("[-] Error calling RegQueryValueExA. Error code:0x%x\n", dwRet);
                RegCloseKey(key);
                return "";
            }

            if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ)
                size += 2;

            valueData = new char[size];
            if (!valueData) {
                RegCloseKey(key);
                return "";
            }

            dwRet = RegQueryValueExA(key, "ProductName", NULL, &type, (LPBYTE)valueData, &size);
            if (dwRet != ERROR_SUCCESS) {
                printf("[-] Error calling RegQueryValueExA. Error code:0x%x\n", dwRet);
                delete[] valueData;
                RegCloseKey(key);
                return "";
            }

            std::string result(valueData);
            delete[] valueData;
            RegCloseKey(key);
            return result;
        }

        static std::string GetExistingTaskGuid(const std::string& computerName, const std::string& taskName) {
            DWORD dwRet = 0;
            DWORD type = 0;
            DWORD size = 0;
            std::string treePath = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree\\";
            std::string treeKey = treePath + taskName;
            HKEY key = NULL;

            RegErrorCode regRetCode = RegistryManager::OpenKeyHandle(&key, computerName, KEY_READ, treeKey);
            if (regRetCode != RegErrorCode::Success)
                return "";

            dwRet = RegQueryValueExA(key, "Id", NULL, &type, NULL, &size);
            if (dwRet != ERROR_SUCCESS) {
                printf("[-] Error calling RegQueryValueExA. Error code:0x%x\n", dwRet);
                RegCloseKey(key);
                return "";
            }

            if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ)
                size += 2;

            std::vector<char> valueData(size);
            dwRet = RegQueryValueExA(key, "Id", NULL, &type, (LPBYTE)valueData.data(), &size);
            if (dwRet != ERROR_SUCCESS) {
                printf("[-] Error calling RegQueryValueExA. Error code:0x%x\n", dwRet);
                RegCloseKey(key);
                return "";
            }

            RegCloseKey(key);
            return std::string(valueData.data());
        }

        static bool CheckSystem() {
            HANDLE hToken = NULL;
            UCHAR bTokenUser[sizeof(TOKEN_USER) + 8 + 4 * SID_MAX_SUB_AUTHORITIES];
            PTOKEN_USER pTokenUser = (PTOKEN_USER)bTokenUser;
            ULONG cbTokenUser;
            SID_IDENTIFIER_AUTHORITY siaNT = SECURITY_NT_AUTHORITY;
            PSID pSystemSid;
            bool bSystem;

            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken);
            if (!GetTokenInformation(hToken, TokenUser, pTokenUser, sizeof(bTokenUser), &cbTokenUser)) {
                printf("[-] Error calling GetTokenInformation. Error code:0x%x\n", GetLastError());
                return false;
            }

            if (!AllocateAndInitializeSid(&siaNT, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &pSystemSid)) {
                printf("[-] Error calling AllocateAndInitializeSid. Error code:0x%x\n", GetLastError());
                return false;
            }

            bSystem = EqualSid(pTokenUser->User.Sid, pSystemSid);
            FreeSid(pSystemSid);
            CloseHandle(hToken);
            return bSystem;
        }

    public:
        static void DeleteTask(const std::string& computerName, const std::string& taskName) {
            std::string plain = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Plain\\";
            std::string task = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks\\";
            std::string tree = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree\\";
            std::string treeKey = tree + taskName;

            HKEY hKeyTree = NULL;
            RegErrorCode regRetCode = RegistryManager::OpenKeyHandle(&hKeyTree, computerName, KEY_QUERY_VALUE, treeKey);
            if (regRetCode == RegErrorCode::ServerInaccessible)
                return;
            if (regRetCode == RegErrorCode::OpenKeyFail) {
                printf("[-] The scheduled task does not exist.\n");
                return;
            }
            RegCloseKey(hKeyTree);

            std::string fullGuid = GetExistingTaskGuid(computerName, taskName);
            RegistryManager::DeleteKey(computerName, treeKey);

            if (!fullGuid.empty()) {
                std::string plainKey = plain + fullGuid;
                std::string taskKey = task + fullGuid;
                RegistryManager::DeleteKey(computerName, plainKey);
                RegistryManager::DeleteKey(computerName, taskKey);
            }

            printf("Successfully deleted scheduled task (%s).\n", taskName.c_str());
        }

        static void AddTask(const std::string& computerName, const std::string& taskName,
            const std::string& cmd, const std::string& argument,
            const std::string& userName, unsigned short scheduleType,
            int hour, int minute, int second, unsigned short dayBitmap) {
            unsigned char author[] = { 0x41, 0x00, 0x75, 0x00, 0x74, 0x00, 0x68, 0x00, 0x6f, 0x00, 0x72, 0x00 };
            std::string taskPath = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\";
            std::string tree = "Tree\\";
            std::string plain = "Plain\\";
            std::string task = "Tasks\\";

            std::string uriPath = "\\" + taskName;
            std::string treeKey = taskPath + tree + taskName;
            std::string fullGuid;

            PSID targetSid = nullptr;
            DWORD domainSize = 0, sizeOfSid = 0;
            LPSTR domainName = nullptr;
            bool userFound, legacyActionVersion = false;
            SID_NAME_USE peUse = SidTypeUnknown;

            // Initialize structures
            FILETIME emptyTime = { 0, 0 };
            AlignedByte empty = { 0, {0, 0, 0, 0, 0, 0, 0} };
            TSTIME emptyTstime = { empty, emptyTime };

            // Convert strings to wide char
            std::vector<wchar_t> cmd_w(cmd.length() + 1);
            std::vector<wchar_t> argument_w(argument.length() + 1);
            std::vector<wchar_t> workingDirectory_w(2);

            MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, cmd.c_str(), -1, cmd_w.data(), (int)cmd_w.size());
            MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, argument.c_str(), -1, argument_w.data(), (int)argument_w.size());
            workingDirectory_w[0] = L'\0';

            int sizeOfCmd = (int)cmd.length() * 2;
            int sizeOfArgument = (int)argument.length() * 2;
            int sizeOfWorkingDirectory = 0;

            // Setup start boundary
            SYSTEMTIME startBoundary = { 1992, 5, 0, 1, hour, minute, 0, 0 };
            FILETIME ftStartBoundary;
            SystemTimeToFileTime(&startBoundary, &ftStartBoundary);

            AlignedByte localized = { 1, {0, 0, 0, 0, 0, 0, 0} };
            TSTIME tsStartBoundary = { localized, ftStartBoundary };

            // Get Windows version
            std::string productName = GetProductName(computerName);
            if (productName.empty()) {
                printf("[-] Unable to obtain the product name of the target system.\n");
                return;
            }
            if (productName.find("2016") != std::string::npos)
                legacyActionVersion = true;

            // Lookup user account
            userFound = LookupAccountNameA(NULL, userName.c_str(), targetSid, &sizeOfSid,
                domainName, &domainSize, &peUse);
            if (!userFound && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
                targetSid = (PSID)malloc(sizeOfSid);
                domainName = (LPSTR)malloc(domainSize * sizeof(CHAR) + 1);

                if (!targetSid || !domainName) {
                    printf("[-] Memory allocation failed.\n");
                    free(targetSid);
                    free(domainName);
                    return;
                }

                userFound = LookupAccountNameA(NULL, userName.c_str(), targetSid, &sizeOfSid,
                    domainName, &domainSize, &peUse);
                free(domainName);
            }

            if (!userFound) {
                printf("[-] Target user not found. Error code: 0x%x\n", GetLastError());
                free(targetSid);
                return;
            }

            // Get existing GUID or generate new one
            fullGuid = GetExistingTaskGuid(computerName, taskName);
            if (fullGuid.empty()) {
                GUID uuid = { 0 };
                RPC_CSTR szRPCGuid = NULL;
                if (UuidCreate(&uuid) == RPC_S_OK && UuidToStringA(&uuid, &szRPCGuid) == RPC_S_OK && szRPCGuid) {
                    char guidBuffer[GUIDSIZE + 1];
                    sprintf_s(guidBuffer, "{%s}", szRPCGuid);
                    fullGuid = guidBuffer;
                    RpcStringFreeA(&szRPCGuid);
                    std::transform(fullGuid.begin(), fullGuid.end(), fullGuid.begin(), ::toupper);
                }
                else {
                    printf("[-] GUID cannot be generated.\n");
                    free(targetSid);
                    return;
                }
            }

            std::string plainKey = taskPath + plain + fullGuid;
            std::string taskKey = taskPath + task + fullGuid;

            // Initialize Actions
            Actions action;
            action.version = legacyActionVersion ? 0x2 : 0x3;
            action.sizeOfAuthor = sizeof(author);
            memcpy(action.author, author, action.sizeOfAuthor);
            action.magic = 0x6666;
            action.id = 0;
            action.sizeOfCmd = sizeOfCmd;
            action.cmd = cmd_w.data();
            action.sizeOfArgument = sizeOfArgument;
            action.argument = argument_w.data();
            action.sizeOfWorkingDirectory = sizeOfWorkingDirectory;
            action.workingDirectory = workingDirectory_w.data();
            action.flags = 0;

            // Serialize Actions
            DWORD totalActionSize = sizeof(short) + sizeof(DWORD) + sizeof(author) + sizeof(short) +
                sizeof(DWORD) + sizeof(DWORD) + sizeOfCmd + sizeof(DWORD) +
                sizeOfArgument + sizeof(DWORD) + sizeOfWorkingDirectory + sizeof(short);

            std::vector<BYTE> actionRaw(totalActionSize);
            BYTE* ptr = actionRaw.data();

            auto copyData = [&ptr](const void* src, size_t size) {
                memcpy(ptr, src, size);
                ptr += size;
                };

            copyData(&action.version, sizeof(short));
            copyData(&action.sizeOfAuthor, sizeof(DWORD));
            copyData(action.author, action.sizeOfAuthor);
            copyData(&action.magic, sizeof(short));
            copyData(&action.id, sizeof(DWORD));
            copyData(&action.sizeOfCmd, sizeof(DWORD));
            copyData(action.cmd, sizeOfCmd);
            copyData(&action.sizeOfArgument, sizeof(DWORD));
            copyData(action.argument, sizeOfArgument);
            copyData(&action.sizeOfWorkingDirectory, sizeof(DWORD));
            copyData(action.workingDirectory, sizeOfWorkingDirectory);
            copyData(&action.flags, sizeof(short));

            // Initialize DynamicInfo
            SYSTEMTIME st;
            FILETIME ft;
            GetLocalTime(&st);
            SystemTimeToFileTime(&st, &ft);

            DynamicInfo dynamicInfo;
            dynamicInfo.magic = 0x3;
            dynamicInfo.ftCreate = ft;
            dynamicInfo.ftLastRun = emptyTime;
            dynamicInfo.dwTaskState = 0;
            dynamicInfo.dwLastErrorCode = 0;
            dynamicInfo.ftLastSuccessfulRun = emptyTime;

            // Initialize Date string
            char dateString[20];
            sprintf_s(dateString, "%04d-%02d-%02dT%02d:%02d:%02d",
                st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);

            // Initialize UserInfo
            AlignedByte skipUser = { 0, {0x48, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48} };
            AlignedByte skipSid = { 0, {0x48, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48} };

            // Initialize OptionalSettings
            OptionalSettings optionalSettings;
            optionalSettings.idleDurationSeconds = 0x258;
            optionalSettings.idleWaitTimeoutSeconds = 0xe10;
            optionalSettings.executionTimeLimitSeconds = 0x3f480;
            optionalSettings.deleteExpiredTaskAfter = 0xffffffff;
            optionalSettings.priority = 0x7;
            optionalSettings.restartOnFailureDelay = 0;
            optionalSettings.restartOnFailureRetries = 0;
            memset(&optionalSettings.networkId, 0, sizeof(GUID));
            optionalSettings.pad0 = 0x48484848;

            // Initialize Header
            AlignedByte version = { 0x17, {0, 0, 0, 0, 0, 0, 0} };
            Header header;
            header.version = version;
            header.startBoundary = emptyTstime;
            header.endBoundary = emptyTstime;

            // Create trigger structures based on SID size
            void* triggerPtr = nullptr;
            size_t triggerSize = 0;

            if (sizeOfSid == 12) {
                UserInfo12 userInfo12;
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

                JobBucket12 jobBucket12;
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

                if (scheduleType == 3) {
                    triggerSize = sizeof(Trigger12) + sizeof(LogonTrigger);
                    Trigger12* trigger12 = (Trigger12*)malloc(triggerSize);
                    trigger12->header = header;
                    trigger12->jobBucket = jobBucket12;

                    LogonTrigger logonTrigger;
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
                    AlignedByte enable = { 1, {0, 0, 0, 0, 0, 0, 0} };
                    logonTrigger.enabled = enable;
                    logonTrigger.unknown1 = empty;
                    logonTrigger.triggerId = 0;
                    logonTrigger.blockPadding = 0x48484848;
                    AlignedByte skipUserTrigger = { 1, {0x48, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48} };
                    logonTrigger.skipUser = skipUserTrigger;

                    memcpy(trigger12->trigger, &logonTrigger, sizeof(LogonTrigger));
                    triggerPtr = trigger12;
                }
                else {
                    triggerSize = sizeof(Trigger12) + sizeof(TimeTrigger);
                    Trigger12* trigger12 = (Trigger12*)malloc(triggerSize);
                    trigger12->header = header;
                    trigger12->jobBucket = jobBucket12;

                    TimeTrigger timeTrigger;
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

                    memcpy(trigger12->trigger, &timeTrigger, sizeof(TimeTrigger));
                    triggerPtr = trigger12;
                }
            }
            else {
                UserInfo28 userInfo28;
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

                JobBucket28 jobBucket28;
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

                if (scheduleType == 3) {
                    triggerSize = sizeof(Trigger28) + sizeof(LogonTrigger);
                    Trigger28* trigger28 = (Trigger28*)malloc(triggerSize);
                    trigger28->header = header;
                    trigger28->jobBucket = jobBucket28;

                    LogonTrigger logonTrigger;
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
                    AlignedByte enable = { 1, {0, 0, 0, 0, 0, 0, 0} };
                    logonTrigger.enabled = enable;
                    logonTrigger.unknown1 = empty;
                    logonTrigger.triggerId = 0;
                    logonTrigger.blockPadding = 0x48484848;
                    AlignedByte skipUserTrigger = { 1, {0x48, 0x48, 0x48, 0x48, 0x48, 0x48, 0x48} };
                    logonTrigger.skipUser = skipUserTrigger;

                    memcpy(trigger28->trigger, &logonTrigger, sizeof(LogonTrigger));
                    triggerPtr = trigger28;
                }
                else {
                    triggerSize = sizeof(Trigger28) + sizeof(TimeTrigger);
                    Trigger28* trigger28 = (Trigger28*)malloc(triggerSize);
                    trigger28->header = header;
                    trigger28->jobBucket = jobBucket28;

                    TimeTrigger timeTrigger;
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

                    memcpy(trigger28->trigger, &timeTrigger, sizeof(TimeTrigger));
                    triggerPtr = trigger28;
                }
            }

            // Initialize security descriptor
            PSECURITY_DESCRIPTOR pSd = nullptr;
            ULONG sdLength = 0;
            ConvertStringSecurityDescriptorToSecurityDescriptorA("O:BAG:SYD:", 1, &pSd, &sdLength);

            printf("Execution Log:\n");

            // Create scheduled task subkeys
            RegErrorCode regRetCode = RegistryManager::AddKey(computerName, plainKey);
            if (regRetCode != RegErrorCode::Success) {
                free(triggerPtr);
                free(targetSid);
                LocalFree(pSd);
                return;
            }

            regRetCode = RegistryManager::AddKey(computerName, treeKey);
            if (regRetCode != RegErrorCode::Success) {
                free(triggerPtr);
                free(targetSid);
                LocalFree(pSd);
                return;
            }

            regRetCode = RegistryManager::AddKey(computerName, taskKey);
            if (regRetCode != RegErrorCode::Success) {
                free(triggerPtr);
                free(targetSid);
                LocalFree(pSd);
                return;
            }

            // Open registry keys
            HKEY hKeyTree = NULL;
            HKEY hKeyTask = NULL;
            RegErrorCode treeRegRetCode = RegistryManager::OpenKeyHandle(&hKeyTree, computerName,
                KEY_QUERY_VALUE | KEY_SET_VALUE, treeKey);
            RegErrorCode taskRegRetCode = RegistryManager::OpenKeyHandle(&hKeyTask, computerName,
                KEY_QUERY_VALUE | KEY_SET_VALUE, taskKey);

            if (treeRegRetCode != RegErrorCode::Success || taskRegRetCode != RegErrorCode::Success) {
                printf("[-] Unable to obtain scheduled task key handle.\n");
                free(triggerPtr);
                free(targetSid);
                LocalFree(pSd);
                if (hKeyTree) RegCloseKey(hKeyTree);
                if (hKeyTask) RegCloseKey(hKeyTask);
                return;
            }

            // Add values for task tree
            LONGLONG index = 3;
            RegistryManager::AddValue(hKeyTree, computerName, treeKey, "Index", REG_DWORD,
                sizeof(DWORD), (LPBYTE)&index, false);
            RegistryManager::AddValue(hKeyTree, computerName, treeKey, "Id", REG_SZ,
                (DWORD)fullGuid.length() + 1, (LPBYTE)fullGuid.c_str(), false);
            RegistryManager::AddValue(hKeyTree, computerName, treeKey, "SD", REG_BINARY,
                sdLength, (LPBYTE)pSd, false);

            // Add values for Task GUID
            RegistryManager::AddValue(hKeyTask, computerName, taskKey, "Author", REG_SZ,
                (DWORD)userName.length() + 1, (LPBYTE)userName.c_str(), false);
            RegistryManager::AddValue(hKeyTask, computerName, taskKey, "Path", REG_SZ,
                (DWORD)uriPath.length() + 1, (LPBYTE)uriPath.c_str(), false);
            RegistryManager::AddValue(hKeyTask, computerName, taskKey, "URI", REG_SZ,
                (DWORD)uriPath.length() + 1, (LPBYTE)uriPath.c_str(), false);
            RegistryManager::AddValue(hKeyTask, computerName, taskKey, "Date", REG_SZ,
                (DWORD)strlen(dateString) + 1, (LPBYTE)dateString, false);

            if (legacyActionVersion) {
                RegistryManager::AddValue(hKeyTask, computerName, taskKey, "Actions", REG_BINARY,
                    totalActionSize - 2, actionRaw.data(), true);
            }
            else {
                RegistryManager::AddValue(hKeyTask, computerName, taskKey, "Actions", REG_BINARY,
                    totalActionSize, actionRaw.data(), true);
            }

            RegistryManager::AddValue(hKeyTask, computerName, taskKey, "DynamicInfo", REG_BINARY,
                sizeof(DynamicInfo), (LPBYTE)&dynamicInfo, false);
            RegistryManager::AddValue(hKeyTask, computerName, taskKey, "Triggers", REG_BINARY,
                (DWORD)triggerSize, (LPBYTE)triggerPtr, true);

            // Print summary
            printf("Scheduled task has been created with the following setup:\n");
            if (!computerName.empty())
                printf("%-30s %s\n", "Target Computer Name:", computerName.c_str());
            printf("%-30s %s\n", "Task Name:", taskName.c_str());
            printf("%-30s %s\n", "Task GUID:", fullGuid.c_str());
            printf("%-30s %s\n", "User to execute the task:", userName.c_str());
            printf("%-30s %s %s\n", "Action:", cmd.c_str(), argument.c_str());

            if (scheduleType == 0) {
                printf("%-30s second\n", "Schedule Type:");
                printf("%-30s every %d seconds\n", "Execution Time:", second);
            }
            else if (scheduleType == 1) {
                printf("%-30s daily\n", "Schedule Type:");
                printf("%-30s %02d:%02d\n", "Execution Time:", hour, minute);
            }
            else if (scheduleType == 2) {
                printf("%-30s weekly\n", "Schedule Type:");
                printf("%-30s %02d:%02d\n", "Execution Time:", hour, minute);
            }
            else if (scheduleType == 3) {
                printf("%-30s logon\n", "Schedule Type:");
            }

            if (computerName.empty()) {
                printf("%-30s MASKYTASKY.exe localhost delete \"%s\"\n\n",
                    "Task Deletion Command:", taskName.c_str());
            }
            else {
                printf("%-30s MASKYTASKY.exe %s delete \"%s\"\n\n",
                    "Task Deletion Command:", computerName.c_str(), taskName.c_str());
            }

            // Cleanup
            RegCloseKey(hKeyTree);
            RegCloseKey(hKeyTask);
            free(triggerPtr);
            free(targetSid);
            LocalFree(pSd);
        }

        static bool ValidateAndExecute(const Arguments& args) {
            if (args.computerName.empty()) {
                if (!CheckSystem()) {
                    printf("[-] You have to run it as SYSTEM.\n");
                    return false;
                }
            }

            if (args.taskOperation == TaskOperation::Add) {
                AddTask(args.computerName, args.taskName, args.program, args.argument,
                    args.userName, args.scheduleType, args.hour, args.minute,
                    args.second, args.dayBitmap);
            }
            else if (args.taskOperation == TaskOperation::Delete) {
                DeleteTask(args.computerName, args.taskName);
            }

            return true;
        }
    };

    // Argument parsing class
    class ArgumentParser {
    private:
        static std::string toLowerCase(const std::string& str) {
            std::string result = str;
            std::transform(result.begin(), result.end(), result.begin(), ::tolower);
            return result;
        }

    public:
        static void PrintHelp() {
            printf("Usage: MASKYTASKY.exe <hostname/localhost> <operation> <taskname> <program> <argument> <username> <scheduletype> <time/second> <day>\n");
            printf("- hostname/localhost: Remote computer name or \"localhost\".\n");
            printf("- operation: add/delete\n");
            printf("  - add: Create or modify a scheduled task using only registry keys. Requires restarting the \"Schedule\" service to load the task definition.\n");
            printf("  - delete: Delete a scheduled task. Requires restarting the \"Schedule\" service to offload the task.\n");
            printf("- taskname: Name of the scheduled task.\n");
            printf("- program: Program to be executed.\n");
            printf("- argument: Arguments for the program.\n");
            printf("- username: User account under which the scheduled task will run.\n");
            printf("- scheduletype: Supported triggers: second, daily, weekly, and logon.\n");
            printf("- time/second (applicable for 'second', 'daily', and 'weekly' triggers):\n");
            printf("  - For 'second' trigger: Specify the frequency in seconds for task execution.\n");
            printf("  - For 'daily' and 'weekly' triggers: Specify the exact time (e.g., 22:30) for task execution.\n");
            printf("- day (applicable for 'weekly' trigger): Days to execute the scheduled task (e.g., monday, thursday).\n");
        }

        static bool ParseArguments(char** args, int arglen, Arguments& arguments) {
            arguments.dayBitmap = 0;

            if (arglen == 1) {
                printf("[-] No computer name (e.g., localhost/remote server hostname) provided.\n");
                return false;
            }
            else if (arglen == 2) {
                printf("[-] No reg task operation (e.g., add/delete) provided.\n");
                return false;
            }

            std::string computerName = args[1];
            std::string operation = toLowerCase(args[2]);

            if (toLowerCase(computerName) == "localhost") {
                arguments.computerName = "";
            }
            else {
                arguments.computerName = computerName;
            }

            if (operation == "add") {
                const char* missingArgs[] = { "task name", "program", "argument",
                                            "username for task execution", "schedule type" };
                for (int i = 3, j = 0; i < 8; i++, j++) {
                    if (arglen == i) {
                        printf("[-] No %s provided.\n", missingArgs[j]);
                        return false;
                    }
                }

                arguments.taskName = args[3];
                arguments.program = args[4];
                arguments.argument = args[5];
                arguments.userName = args[6];
                std::string scheduleType = toLowerCase(args[7]);

                arguments.taskOperation = TaskOperation::Add;
                bool foundScheduleType = false;

                for (int i = 0; i < sizeof(SCHEDULETYPES) / sizeof(SCHEDULETYPES[0]); i++) {
                    if (scheduleType == SCHEDULETYPES[i]) {
                        arguments.scheduleType = i;
                        foundScheduleType = true;

                        if (i <= 2 && arglen == 8) {
                            printf("[-] Please provide scheduled task execution time (e.g., 22:15).\n");
                            return false;
                        }

                        if (i == 2) { // weekly
                            if (arglen == 9) {
                                printf("[-] Please provide days (e.g., monday,friday) for weekly execution.\n");
                                return false;
                            }
                            std::string day = toLowerCase(args[9]);
                            for (int j = 0; j < 7; j++) {
                                if (day.find(DAYS[j]) != std::string::npos)
                                    arguments.dayBitmap += (1 << j);
                            }
                        }

                        if (i <= 2) { // second, daily, or weekly
                            std::string time = args[8];
                            if (scheduleType == "second") {
                                arguments.hour = 0;
                                arguments.minute = 0;
                                arguments.second = std::stoi(time);
                            }
                            else {
                                size_t colonPos = time.find(':');
                                if (colonPos != std::string::npos) {
                                    arguments.hour = std::stoi(time.substr(0, colonPos));
                                    arguments.minute = std::stoi(time.substr(colonPos + 1));
                                    if (arguments.hour > 23 || arguments.minute > 59) {
                                        printf("[-] Wrong time format (e.g., 15:30).\n");
                                        return false;
                                    }
                                }
                                else {
                                    printf("[-] Wrong time format (e.g., 15:30).\n");
                                    return false;
                                }
                            }
                        }
                    }
                }

                if (!foundScheduleType) {
                    printf("[-] Unknown schedule type '%s'.\n", scheduleType.c_str());
                    return false;
                }
            }
            else if (operation == "delete") {
                if (arglen == 3) {
                    printf("[-] No task name provided.\n");
                    return false;
                }

                arguments.taskName = args[3];
                arguments.taskOperation = TaskOperation::Delete;
            }
            else {
                printf("[-] Unknown command '%s'.\n", operation.c_str());
                return false;
            }

            return true;
        }
    };

} // namespace MASKYTASKY

// DLL Entry Point
BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call) {
    case DLL_PROCESS_ATTACH:
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
    case DLL_PROCESS_DETACH:
        break;
    }
    return TRUE;
}

// Exported C functions
extern "C" {

    MASKYTASKY_API BOOL AddScheduledTask(
        LPCSTR computerName,
        LPCSTR taskName,
        LPCSTR program,
        LPCSTR argument,
        LPCSTR userName,
        LPCSTR scheduleType,
        LPCSTR time,
        LPCSTR days
    ) {
        MASKYTASKY::Arguments args;
        args.computerName = computerName ? computerName : "";
        args.taskName = taskName;
        args.program = program;
        args.argument = argument;
        args.userName = userName;
        args.taskOperation = MASKYTASKY::TaskOperation::Add;
        args.dayBitmap = 0;

        // Parse schedule type
        std::string schedType = scheduleType;
        std::transform(schedType.begin(), schedType.end(), schedType.begin(), ::tolower);

        for (int i = 0; i < 4; i++) {
            if (schedType == MASKYTASKY::SCHEDULETYPES[i]) {
                args.scheduleType = i;
                break;
            }
        }

        // Parse time
        if (schedType == "second") {
            args.second = std::stoi(time);
            args.hour = 0;
            args.minute = 0;
        }
        else if (schedType == "daily" || schedType == "weekly") {
            std::string timeStr = time;
            size_t colonPos = timeStr.find(':');
            if (colonPos != std::string::npos) {
                args.hour = std::stoi(timeStr.substr(0, colonPos));
                args.minute = std::stoi(timeStr.substr(colonPos + 1));
            }
        }

        // Parse days for weekly
        if (schedType == "weekly" && days) {
            std::string daysStr = days;
            std::transform(daysStr.begin(), daysStr.end(), daysStr.begin(), ::tolower);
            for (int i = 0; i < 7; i++) {
                if (daysStr.find(MASKYTASKY::DAYS[i]) != std::string::npos) {
                    args.dayBitmap += (1 << i);
                }
            }
        }

        return MASKYTASKY::TaskManager::ValidateAndExecute(args) ? TRUE : FALSE;
    }

    MASKYTASKY_API BOOL DeleteScheduledTask(LPCSTR computerName, LPCSTR taskName) {
        MASKYTASKY::Arguments args;
        args.computerName = computerName ? computerName : "";
        args.taskName = taskName;
        args.taskOperation = MASKYTASKY::TaskOperation::Delete;

        return MASKYTASKY::TaskManager::ValidateAndExecute(args) ? TRUE : FALSE;
    }

    MASKYTASKY_API void ExecuteMASKYTASKY(int argc, char* argv[]) {
        if (argc == 2 && (_stricmp(argv[1], "-h") == 0 || _stricmp(argv[1], "--help") == 0)) {
            MASKYTASKY::ArgumentParser::PrintHelp();
            return;
        }

        MASKYTASKY::Arguments arguments;
        if (!MASKYTASKY::ArgumentParser::ParseArguments(argv, argc, arguments)) {
            return;
        }

        MASKYTASKY::TaskManager::ValidateAndExecute(arguments);
    }

} // extern "C"
