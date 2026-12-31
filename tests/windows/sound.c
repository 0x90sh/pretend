// Emulator only: plays and records sound.
// libs: user32 winmm ole32 dsound xaudio2
// says: wave: open 0, write 0 0, done 2, on time 1, position 88200
// says: wave: closed 1
// says: loop: on time 1
// says: pause: still 1, goes on 1
// says: reset: done 1, position 0
// says: record: 0, full 1, silent 1, on time 1
// says: sound of a file: 1, on time 1
// says: sound in memory: 1, on time 1
// says: in the background: 1, at once 1
// says: again and again: 1, stopped 1
// says: a sound of the system: 1
// says: commands: open 0, length 200, play 0 1, mode stopped, close 0
// says: beep 1 1, message 1
// says: shared: 0, frames 480 now and then 1, meter 1, clock 1
// says: microphone: 0, silent 1
// says: direct: 0, runs 1, told 1, stopped 1
// says: engine: 0, end 1, on time 1
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <mmsystem.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <endpointvolume.h>
#include <dsound.h>
#include <xaudio2.h>
#include <math.h>
#include <stdio.h>

DEFINE_GUID(Enumerators, 0xBCDE0395, 0xE52F, 0x467C, 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E);
DEFINE_GUID(Enumerator, 0xA95664D2, 0x9614, 0x4F35, 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6);
DEFINE_GUID(Client, 0x1CB9AD4C, 0xDBFA, 0x4C32, 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2);
DEFINE_GUID(Render, 0xF294ACFC, 0x3146, 0x4483, 0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2);
DEFINE_GUID(Capture, 0xC8ADBD64, 0xE71E, 0x48A0, 0xA4, 0xDE, 0x18, 0x5C, 0x39, 0x5C, 0xD3, 0x17);
DEFINE_GUID(Clock, 0xCD63314F, 0x3FBA, 0x4A1B, 0x81, 0x2C, 0xEF, 0x96, 0x35, 0x87, 0x28, 0xE7);
DEFINE_GUID(Meter, 0xC02216F6, 0x8C67, 0x4B5B, 0x9D, 0x00, 0xD0, 0x08, 0xE7, 0x3E, 0x00, 0x64);

#define RATE 44100
static short tone[RATE * 2];
static WAVEFORMATEX cd = {WAVE_FORMAT_PCM, 2, RATE, RATE * 4, 4, 16, 0};
static DWORD began;
static void start(void) { began = timeGetTime(); }
static int took(DWORD ms) {
    DWORD t = timeGetTime() - began;
    if (t + 30 < ms || t > ms + 250) printf("%lu instead of %lu ms\n", t, ms);
    return t + 30 >= ms && t <= ms + 250;
}

static volatile LONG done, gone;
static void CALLBACK told(HWAVEOUT h, UINT what, DWORD_PTR x, DWORD_PTR a, DWORD_PTR b) {
    if (what == WOM_DONE) done++;
    if (what == WOM_CLOSE) gone++;
}
static void wave(void) {
    HWAVEOUT h;
    WAVEHDR a = {(char *)tone, RATE}, b = {(char *)tone + RATE, RATE};
    int o = waveOutOpen(&h, WAVE_MAPPER, &cd, (DWORD_PTR)told, 0, CALLBACK_FUNCTION);
    waveOutPrepareHeader(h, &a, sizeof a);
    waveOutPrepareHeader(h, &b, sizeof b);
    start();
    int r = waveOutWrite(h, &a, sizeof a), s = waveOutWrite(h, &b, sizeof b);
    while (!(b.dwFlags & WHDR_DONE)) Sleep(5);
    int t = took(500);
    MMTIME at = {TIME_BYTES};
    waveOutGetPosition(h, &at, sizeof at);
    printf("wave: open %d, write %d %d, done %ld, on time %d, position %lu\n", o, r, s, done, t, at.u.cb);
    waveOutUnprepareHeader(h, &a, sizeof a);
    waveOutUnprepareHeader(h, &b, sizeof b);
    waveOutClose(h);
    Sleep(20);
    printf("wave: closed %ld\n", gone);

    HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL);
    waveOutOpen(&h, 0, &cd, (DWORD_PTR)e, 0, CALLBACK_EVENT);
    WAVEHDR c = {(char *)tone, RATE / 5 * 2 / 4 * 4};
    c.dwFlags = WHDR_BEGINLOOP | WHDR_ENDLOOP;
    c.dwLoops = 4;
    waveOutPrepareHeader(h, &c, sizeof c);
    c.dwFlags |= WHDR_BEGINLOOP | WHDR_ENDLOOP;
    start();
    waveOutWrite(h, &c, sizeof c);
    while (!(c.dwFlags & WHDR_DONE)) WaitForSingleObject(e, 1000);
    printf("loop: on time %d\n", took(400));

    waveOutReset(h);
    WAVEHDR d = {(char *)tone, RATE * 2};
    waveOutPrepareHeader(h, &d, sizeof d);
    waveOutWrite(h, &d, sizeof d);
    Sleep(100);
    waveOutPause(h);
    Sleep(50);
    MMTIME x = {TIME_BYTES}, y = {TIME_BYTES};
    waveOutGetPosition(h, &x, sizeof x);
    Sleep(100);
    waveOutGetPosition(h, &y, sizeof y);
    int still = x.u.cb == y.u.cb;
    waveOutRestart(h);
    Sleep(100);
    waveOutGetPosition(h, &y, sizeof y);
    printf("pause: still %d, goes on %d\n", still, y.u.cb > x.u.cb);
    waveOutReset(h);
    waveOutGetPosition(h, &y, sizeof y);
    printf("reset: done %d, position %lu\n", (d.dwFlags & WHDR_DONE) != 0, y.u.cb);
    waveOutClose(h);
    CloseHandle(e);
}

static int silent(const short *p, int n) {
    while (n && !*p) p++, n--;
    return !n;
}
static void microphone(void) {
    HWAVEIN h;
    WAVEFORMATEX f = {WAVE_FORMAT_PCM, 1, 16000, 32000, 2, 16, 0};
    static short b[1600];
    memset(b, 1, sizeof b);
    HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL);
    int r = waveInOpen(&h, WAVE_MAPPER, &f, (DWORD_PTR)e, 0, CALLBACK_EVENT);
    WAVEHDR a = {(char *)b, sizeof b};
    waveInPrepareHeader(h, &a, sizeof a);
    waveInAddBuffer(h, &a, sizeof a);
    start();
    waveInStart(h);
    while (!(a.dwFlags & WHDR_DONE)) WaitForSingleObject(e, 1000);
    printf("record: %d, full %d, silent %d, on time %d\n", r, a.dwBytesRecorded == sizeof b, silent(b, 1600), took(100));
    waveInStop(h);
    waveInReset(h);
    waveInClose(h);
    CloseHandle(e);
}

static BYTE file[44 + RATE * 4 / 5];
static void files(void) {
    DWORD n = sizeof file - 44, words[] = {0x46464952, sizeof file - 8, 0x45564157, 0x20746d66, 16};
    memcpy(file, words, 20);
    memcpy(file + 20, &cd, 16);
    memcpy(file + 36, "data", 4);
    memcpy(file + 40, &n, 4);
    memcpy(file + 44, tone, n);
    FILE *f = fopen("ring.wav", "wb");
    fwrite(file, 1, sizeof file, f);
    fclose(f);

    start();
    int r = PlaySoundW(L"ring.wav", NULL, SND_FILENAME | SND_NODEFAULT);
    printf("sound of a file: %d, on time %d\n", r, took(200));
    start();
    r = PlaySoundA((char *)file, NULL, SND_MEMORY | SND_NODEFAULT);
    printf("sound in memory: %d, on time %d\n", r, took(200));
    start();
    r = PlaySoundW(L"ring.wav", NULL, SND_FILENAME | SND_ASYNC);
    printf("in the background: %d, at once %d\n", r, timeGetTime() - began < 100);
    r = PlaySoundW(L"ring.wav", NULL, SND_FILENAME | SND_ASYNC | SND_LOOP);
    Sleep(500);
    printf("again and again: %d, stopped %d\n", r, PlaySoundW(NULL, NULL, 0));
    printf("a sound of the system: %d\n", PlaySoundW(L"SystemAsterisk", NULL, SND_ALIAS));

    char length[64] = "", mode[64] = "";
    int o = mciSendStringA("open ring.wav type waveaudio alias ring", NULL, 0, NULL);
    mciSendStringA("status ring length", length, sizeof length, NULL);
    start();
    int p = mciSendStringA("play ring wait", NULL, 0, NULL), t = took(200);
    mciSendStringA("status ring mode", mode, sizeof mode, NULL);
    printf("commands: open %d, length %s, play %d %d, mode %s, close %d\n", o, length, p, t, mode, (int)mciSendStringA("close ring", NULL, 0, NULL));
    remove("ring.wav");
    start();
    r = Beep(440, 200);
    t = took(200);
    printf("beep %d %d, message %d\n", r, t, MessageBeep(MB_ICONERROR));
}

static void shared(void) {
    IMMDeviceEnumerator *all;
    IMMDevice *d;
    IAudioClient *c;
    IAudioRenderClient *out;
    IAudioClock *clock;
    IAudioMeterInformation *meter;
    WAVEFORMATEX *f;
    UINT32 size, pad;
    BYTE *data;
    CoCreateInstance(&Enumerators, NULL, CLSCTX_ALL, &Enumerator, (void **)&all);
    IMMDeviceEnumerator_GetDefaultAudioEndpoint(all, eRender, eConsole, &d);
    IMMDevice_Activate(d, &Client, CLSCTX_ALL, NULL, (void **)&c);
    IMMDevice_Activate(d, &Meter, CLSCTX_ALL, NULL, (void **)&meter);
    IAudioClient_GetMixFormat(c, &f);
    HRESULT r = IAudioClient_Initialize(c, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 200000, 0, f, NULL);
    HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL);
    IAudioClient_SetEventHandle(c, e);
    IAudioClient_GetBufferSize(c, &size);
    IAudioClient_GetService(c, &Render, (void **)&out);
    IAudioClient_GetService(c, &Clock, (void **)&clock);
    int sums = 0, loud = 0;
    IAudioClient_Start(c);
    for (int i = 0; i < 20; i++) {
        WaitForSingleObject(e, 1000);
        IAudioClient_GetCurrentPadding(c, &pad);
        if (i > 2 && size - pad == 480) sums++;
        IAudioRenderClient_GetBuffer(out, size - pad, &data);
        for (UINT32 k = 0; k < (size - pad) * f->nChannels; k++) ((float *)data)[k] = k % 32 < 16 ? 0.25f : -0.25f;
        IAudioRenderClient_ReleaseBuffer(out, size - pad, 0);
        float peak = 0;
        IAudioMeterInformation_GetPeakValue(meter, &peak);
        loud += peak > 0.24f && peak < 0.26f;
    }
    UINT64 at, hz;
    IAudioClock_GetFrequency(clock, &hz);
    IAudioClock_GetPosition(clock, &at, NULL);
    IAudioClient_Stop(c);
    double s = (double)at / hz;
    printf("shared: %lx, frames 480 now and then %d, meter %d, clock %d\n", r, sums > 10, loud > 10, s > 0.12 && s < 0.25);
    IAudioRenderClient_Release(out);
    IAudioClock_Release(clock);
    IAudioClient_Release(c);

    IAudioCaptureClient *in;
    IMMDeviceEnumerator_GetDefaultAudioEndpoint(all, eCapture, eConsole, &d);
    IMMDevice_Activate(d, &Client, CLSCTX_ALL, NULL, (void **)&c);
    r = IAudioClient_Initialize(c, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM, 1000000, 0, &cd, NULL);
    IAudioClient_GetService(c, &Capture, (void **)&in);
    IAudioClient_Start(c);
    Sleep(60);
    UINT32 n = 0, whole = 0;
    DWORD flags;
    int quiet = 1;
    while (IAudioCaptureClient_GetBuffer(in, &data, &n, &flags, NULL, NULL) == S_OK && n) {
        quiet &= silent((short *)data, n * 2);
        whole += n;
        IAudioCaptureClient_ReleaseBuffer(in, n);
    }
    printf("microphone: %lx, silent %d\n", r, quiet && whole >= 441 * 3);
    IAudioClient_Stop(c);
    IAudioCaptureClient_Release(in);
    IAudioClient_Release(c);
    CloseHandle(e);
}

static void direct(void) {
    IDirectSound8 *d;
    HRESULT r = DirectSoundCreate8(NULL, &d, NULL);
    if (r) {
        printf("direct: %lx\n", r);
        return;
    }
    IDirectSound8_SetCooperativeLevel(d, GetDesktopWindow(), DSSCL_PRIORITY);
    DSBUFFERDESC how = {sizeof how, DSBCAPS_GLOBALFOCUS | DSBCAPS_GETCURRENTPOSITION2 | DSBCAPS_CTRLPOSITIONNOTIFY, RATE * 4 / 5, 0, &cd};
    IDirectSoundBuffer *b;
    IDirectSoundNotify *n;
    r = IDirectSound8_CreateSoundBuffer(d, &how, &b, NULL);
    void *p, *q;
    DWORD k, l, at = 0, state = 0;
    IDirectSoundBuffer_Lock(b, 0, 0, &p, &k, &q, &l, DSBLOCK_ENTIREBUFFER);
    memcpy(p, tone, k);
    IDirectSoundBuffer_Unlock(b, p, k, q, l);
    IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundNotify, (void **)&n);
    HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL);
    DSBPOSITIONNOTIFY end = {DSBPN_OFFSETSTOP, e};
    IDirectSoundNotify_SetNotificationPositions(n, 1, &end);
    IDirectSoundBuffer_Play(b, 0, 0, 0);
    Sleep(100);
    IDirectSoundBuffer_GetCurrentPosition(b, &at, NULL);
    int stop = WaitForSingleObject(e, 2000) == WAIT_OBJECT_0;
    IDirectSoundBuffer_GetStatus(b, &state);
    printf("direct: %lx, runs %d, told %d, stopped %d\n", r, at > 0, stop, !(state & DSBSTATUS_PLAYING));
    IDirectSoundNotify_Release(n);
    IDirectSoundBuffer_Release(b);
    IDirectSound8_Release(d);
    CloseHandle(e);
}

static HANDLE over;
static void STDMETHODCALLTYPE nothing(IXAudio2VoiceCallback *t) {}
static void STDMETHODCALLTYPE pass(IXAudio2VoiceCallback *t, UINT32 n) {}
static void STDMETHODCALLTYPE ended(IXAudio2VoiceCallback *t, void *x) { SetEvent(over); }
static void STDMETHODCALLTYPE other(IXAudio2VoiceCallback *t, void *x) {}
static void STDMETHODCALLTYPE failed(IXAudio2VoiceCallback *t, void *x, HRESULT e) {}
static void engine(void) {
    IXAudio2 *x;
    IXAudio2MasteringVoice *m;
    IXAudio2SourceVoice *v;
    IXAudio2VoiceCallbackVtbl calls = {pass, nothing, nothing, other, ended, other, failed};
    IXAudio2VoiceCallback back = {&calls};
    over = CreateEventW(NULL, FALSE, FALSE, NULL);
    HRESULT r = XAudio2Create(&x, 0, XAUDIO2_DEFAULT_PROCESSOR);
    if (!r) r = IXAudio2_CreateMasteringVoice(x, &m, 0, 0, 0, NULL, NULL, 6);
    if (!r) r = IXAudio2_CreateSourceVoice(x, &v, &cd, 0, 2.0f, &back, NULL, NULL);
    if (r) {
        printf("engine: %lx\n", r);
        return;
    }
    XAUDIO2_BUFFER b = {XAUDIO2_END_OF_STREAM, RATE, (BYTE *)tone};
    IXAudio2SourceVoice_SubmitSourceBuffer(v, &b, NULL);
    start();
    IXAudio2SourceVoice_Start(v, 0, 0);
    int e = WaitForSingleObject(over, 3000) == WAIT_OBJECT_0;
    printf("engine: %lx, end %d, on time %d\n", r, e, took(250));
    IXAudio2SourceVoice_DestroyVoice(v);
    IXAudio2MasteringVoice_DestroyVoice(m);
    IXAudio2_Release(x);
}

int main(void) {
    for (int i = 0; i < RATE; i++) tone[i * 2] = tone[i * 2 + 1] = (short)(8000 * sin(i * 440 * 6.2831853 / RATE));
    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    wave();
    microphone();
    files();
    shared();
    direct();
    engine();
    return 0;
}
