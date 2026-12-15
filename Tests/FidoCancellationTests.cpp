// Exercise the real libfido2 assertion receive loop with a silent USB transport.
#include "FIDODevice.h"
#include "FIDOException.h"
#include "FidoTestData.h"
#include "LocalFidoTypes.h"
#include <Windows.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>

namespace
{
    void Check(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
    struct FakeKey
    {
        std::array<unsigned char, 64> init{};
        bool initializing = false;
        bool keepalive = false;
        bool reply = false;
        bool unplug = false;
        int reads = 0;
        int cancelAfter = 2;
        int largestWait = 0;
        int cancels = 0;
        int assertions = 0;
        int registrations = 0;
        std::vector<unsigned char> credentialReply;
        size_t offset = 0;
        DWORD thread = GetCurrentThreadId();
    };
    thread_local FakeKey* currentKey = nullptr;
    void* Open(const char*) { return currentKey; }
    void Close(void*) {}
    int Write(void* handle, const unsigned char* data, size_t length)
    {
        auto& key = *static_cast<FakeKey*>(handle);
        if (length == 65 && data[5] == 0x86) // CTAPHID_INIT
        {
            key.init.fill(0);
            std::memcpy(key.init.data(), data + 1, 4);
            key.init[4] = 0x86;
            key.init[6] = 17;
            std::memcpy(key.init.data() + 7, data + 8, 8); // nonce
            key.init[15] = 1; key.init[16] = 2; key.init[17] = 3; key.init[18] = 4;
            key.init[19] = 2;
            key.initializing = true;
        }
        if (length == 65 && data[5] == 0x91) ++key.cancels;
        if (length == 65 && data[5] == 0x90 && data[8] == 0x02) ++key.assertions;
        if (length == 65 && data[5] == 0x90 && data[8] == 0x01) ++key.registrations;
        return static_cast<int>(length);
    }
    int Read(void* handle, unsigned char* data, size_t length, int ms)
    {
        auto& key = *static_cast<FakeKey*>(handle);
        if (key.initializing)
        {
            key.initializing = false;
            std::memcpy(data, key.init.data(), length);
            return static_cast<int>(length);
        }
        ++key.reads;
        key.largestWait = (std::max)(key.largestWait, ms);
        if (key.unplug) return -1;
        // Bound a regression's duration even if it requests the old 120s wait.
        Sleep(ms < 0 ? 1500 : (std::min)(ms, 1500));
        if (!key.keepalive && !key.reply && key.credentialReply.empty()) return 0;
        std::memset(data, 0, length);
        data[0] = 1; data[1] = 2; data[2] = 3; data[3] = 4;
        if (!key.credentialReply.empty())
        {
            if (key.offset >= key.credentialReply.size()) return -1;
            const size_t header = key.offset ? 5 : 7;
            data[4] = key.offset ? static_cast<unsigned char>(key.reads - 2) : 0x90;
            if (!key.offset)
            {
                data[5] = static_cast<unsigned char>(key.credentialReply.size() >> 8);
                data[6] = static_cast<unsigned char>(key.credentialReply.size());
            }
            const auto count = (std::min)(length - header, key.credentialReply.size() - key.offset);
            std::memcpy(data + header, key.credentialReply.data() + key.offset, count);
            key.offset += count;
            return static_cast<int>(length);
        }
        data[4] = key.reply ? 0x90 : 0xbb;
        data[6] = 1;
        data[7] = key.reply ? FIDO_ERR_NO_CREDENTIALS : 2;
        return static_cast<int>(length);
    }
    int Cancel(void* context)
    {
        auto& key = *static_cast<FakeKey*>(context);
        Check(key.thread == GetCurrentThreadId(), "cancel callback moved off caller thread");
        return key.cancelAfter >= 0 && key.reads >= key.cancelAfter;
    }
    void Run(bool keepalive, int cancelAfter, bool reply, bool unplug, int timeout, bool polling = true)
    {
        FakeKey key;
        key.keepalive = keepalive; key.cancelAfter = cancelAfter; key.reply = reply; key.unplug = unplug;
        currentKey = &key;
        fido_dev_t* device = fido_dev_new();
        fido_assert_t* assertion = fido_assert_new();
        Check(device && assertion, "allocate fake ceremony");
        const fido_dev_io_t io{ Open, Close, Read, Write };
        Check(fido_dev_set_io_functions(device, &io) == FIDO_OK, "set fake USB I/O");
        Check(fido_dev_open(device, "fake") == FIDO_OK, "open fake USB key");
        fido_dev_force_fido2(device);
        unsigned char hash[32]{};
        Check(fido_assert_set_clientdata_hash(assertion, hash, sizeof(hash)) == FIDO_OK, "set hash");
        Check(fido_assert_set_rp(assertion, "test.local") == FIDO_OK, "set RP");
        Check(fido_assert_set_up(assertion, FIDO_OPT_TRUE) == FIDO_OK, "set UP");
        Check(fido_dev_set_timeout(device, timeout) == FIDO_OK, "set timeout");
        if (polling) fido_dev_set_cancel_callback(device, Cancel, &key);
        const auto started = GetTickCount64();
        const int status = fido_dev_get_assert(device, assertion, nullptr);
        const auto elapsed = GetTickCount64() - started;
        Check(key.assertions == 1, "polling resubmitted the assertion request");
        fido_dev_set_cancel_callback(device, nullptr, nullptr);
        if (cancelAfter >= 0)
        {
            Check(key.reads == cancelAfter, "assertion did not stop when cancelled");
            Check(status != FIDO_OK && status != FIDO_ERR_NO_CREDENTIALS, "cancelled response accepted");
            Check(elapsed < 1000 && key.largestWait <= 100, "cancellation waited for touch/ceremony timeout");
            Check(fido_dev_cancel(device) == FIDO_OK && key.cancels == 1, "cancel not sent on same channel");
        }
        else if (reply) Check(status == FIDO_ERR_NO_CREDENTIALS, "normal response was lost during polling");
        else if (!unplug) Check(status != FIDO_OK && elapsed >= 250 && elapsed < 1000, "polling changed ceremony timeout");
        else Check(status != FIDO_OK && elapsed < 1000, "unplug did not stop assertion");
        fido_assert_free(&assertion);
        fido_dev_close(device);
        fido_dev_free(&device);
        currentKey = nullptr;
    }

    void RunRegistration(bool keepalive, bool completed)
    {
        Fixture fixture;
        FakeKey key;
        key.keepalive = keepalive;
        if (completed)
        {
            key.cancelAfter = 1;
            const auto data = fixture.RegistrationData();
            auto reply = cbor_new_definite_map(3);
            Add(reply, cbor_build_uint8(1), cbor_build_string("none"));
            Add(reply, cbor_build_uint8(2), cbor_build_bytestring(data.data(), data.size()));
            Add(reply, cbor_build_uint8(3), cbor_new_definite_map(0));
            key.credentialReply = Serialize(reply);
            cbor_decref(&reply);
            key.credentialReply.insert(key.credentialReply.begin(), FIDO_OK);
        }
        currentKey = &key;
        auto device = fido_dev_new();
        auto credential = fido_cred_new();
        const fido_dev_io_t io{ Open, Close, Read, Write };
        Check(device && credential && fido_dev_set_io_functions(device, &io) == FIDO_OK &&
            fido_dev_open(device, "fake") == FIDO_OK, "open fake registration key");
        fido_dev_force_fido2(device);
        unsigned char hash[32]{};
        Check(fido_cred_set_clientdata_hash(credential, hash, sizeof(hash)) == FIDO_OK &&
            fido_cred_set_rp(credential, fixture.rpId.c_str(), "Test") == FIDO_OK &&
            fido_cred_set_user(credential, hash, sizeof(hash), "user", "User", nullptr) == FIDO_OK &&
            fido_cred_set_type(credential, COSE_ES256) == FIDO_OK &&
            fido_dev_set_timeout(device, 3000) == FIDO_OK, "configure registration");
        fido_dev_set_cancel_callback(device, Cancel, &key);
        const auto status = fido_dev_make_cred(device, credential, nullptr);
        fido_dev_set_cancel_callback(device, nullptr, nullptr);
        Check(key.registrations == 1 && key.largestWait <= 100, "registration resubmitted or not cancellable");
        if (completed)
            Check(status == FIDO_OK && key.reads > key.cancelAfter && fido_cred_id_len(credential) == fixture.credentialId.size() &&
                std::memcmp(fido_cred_id_ptr(credential), fixture.credentialId.data(), fixture.credentialId.size()) == 0,
                "simultaneous cancellation discarded a completed registration");
        else
            Check(status != FIDO_OK && key.reads == key.cancelAfter && fido_dev_cancel(device) == FIDO_OK && key.cancels == 1,
                "registration ignored cancellation");
        fido_cred_free(&credential);
        fido_dev_close(device);
        fido_dev_free(&device);
        currentKey = nullptr;
    }
}

void TestFidoCancellation()
{
    fido_init(FIDO_DISABLE_U2F_FALLBACK);
    Run(false, 2, false, false, 120000); // Silent key: no touch, no keepalive.
    Run(true, 2, false, false, 120000);  // Key keeps asking for touch.
    Run(false, 0, false, false, 120000); // Cancel before first read.
    Run(false, 1, true, false, 120000);  // Cancellation wins over a simultaneous response.
    Run(false, -1, true, false, 120000);
    Run(false, -1, true, false, 20, false); // Original I/O path without callback.
    Run(false, -1, false, false, 300);
    Run(false, -1, false, true, 120000);
    RunRegistration(false, false);
    RunRegistration(true, false);
    RunRegistration(false, true);
    FIDOSignResponse response;
    response.clientdata = "stale";
    Check(FIDODevice{}.Sign({}, "", "", response, [] { return false; }) == FIDO_ERR_KEEPALIVE_CANCEL,
        "Sign ignored initial cancellation");
    Check(response.clientdata.empty() && response.assertions.empty(), "Sign retained cancelled response");
    const auto deadline = localfido::DeviceDeadline(130000, 10000);
    Check(deadline == 125000 && localfido::RemainingTime(deadline, 40000, 120000) == 85000,
        "device selection restarted the Broker deadline");
    Check(localfido::RemainingTime(deadline, 120000, 120000) == 5000 &&
        localfido::RemainingTime(deadline, 125000, 120000) == 0, "PIN wait extended the ceremony");
    Check(!localfido::DeviceDeadline(130000, 125000) && !localfido::DeviceDeadline(130000, 130001) &&
        !localfido::DeviceDeadline(130001, 10000), "invalid Broker lifetime accepted");
    FIDOSignRequest expired;
    expired.deadlineMs = GetTickCount64();
    Check(FIDODevice{}.Sign(expired, "", "", response) == FIDO_ERR_USER_ACTION_TIMEOUT,
        "Sign started after the shared deadline");
    size_t selected = 0;
    Check(FIDODevice::SelectByTouch({}, selected, {}, expired.deadlineMs) == FIDO_ERR_USER_ACTION_TIMEOUT,
        "selection ignored the shared deadline");
    for (const bool cancel : { false, true })
    {
        FIDORegistrationRequest registration;
        registration.deadlineMs = expired.deadlineMs;
        try
        {
            FIDODevice{}.Register(registration, "", "", [cancel] { return !cancel; });
            Check(false, "stopped registration reached the device");
        }
        catch (const FIDOException& error)
        {
            Check(error.getErrorCode() == (cancel ? FIDO_ERR_KEEPALIVE_CANCEL : FIDO_ERR_USER_ACTION_TIMEOUT),
                "Register failed to distinguish cancellation and timeout");
        }
    }
}
