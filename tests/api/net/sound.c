// winmm. Devices are opened, but nothing is played; playback is in tests/windows/sound.c, which only
// runs emulated.
#include "../api.h"
#include <mmsystem.h>
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "user32.lib")

static WAVEFORMATEX cd(void) {
    WAVEFORMATEX f = {WAVE_FORMAT_PCM, 2, 44100, 44100 * 4, 4, 16, 0};
    return f;
}
static HWAVEOUT out(void) {
    HWAVEOUT h = NULL;
    WAVEFORMATEX f = cd();
    waveOutOpen(&h, WAVE_MAPPER, &f, 0, 0, CALLBACK_NULL);
    return h;
}
static HMIDIOUT synth(void) {
    HMIDIOUT h = NULL;
    midiOutOpen(&h, MIDI_MAPPER, 0, 0, CALLBACK_NULL);
    return h;
}
static char silence[17640];

T(timeGetTime) {
    DWORD a = timeGetTime(), t = GetTickCount();
    say("near the other clock %d", a - t < 100 || t - a < 100);
    Sleep(50);
    DWORD d = timeGetTime() - a;
    say("%d", d >= 45 && d < 1000);
}
T(timeBeginPeriod) {
    TIMECAPS c;
    UINT r = timeGetDevCaps(&c, sizeof c);
    say("%u %u %u", r, c.wPeriodMin, c.wPeriodMax);
    say("%u", timeBeginPeriod(1));
    DWORD a = timeGetTime();
    for (int i = 0; i < 20; i++) Sleep(1);
    say("short sleeps %d", timeGetTime() - a < 200);
    timeEndPeriod(1);
    say("0: %u", timeBeginPeriod(0));
    say("much: %u", timeBeginPeriod(2000000));
    timeEndPeriod(2000000);
}
T(timeEndPeriod) {
    timeBeginPeriod(5);
    say("%u", timeEndPeriod(5));
    say("without a start: %u", timeEndPeriod(7));
    say("0: %u", timeEndPeriod(0));
}
T(PlaySoundW) {
    say("stop %d", PlaySoundW(NULL, NULL, 0));
    say("purge %d", PlaySoundW(NULL, NULL, SND_PURGE));
    say_e("no file", PlaySoundW(L"nothing-here.wav", NULL, SND_FILENAME | SND_NODEFAULT));
    say_e("no resource", PlaySoundW(L"NOTHING", GetModuleHandleW(NULL), SND_RESOURCE | SND_NODEFAULT));
    say_e("no sound in memory", PlaySoundW((void *)"RIFF junk and more junk", NULL, SND_MEMORY | SND_NODEFAULT));
    say_e("no event", PlaySoundW(L"NothingLikeThis", NULL, SND_ALIAS | SND_NODEFAULT));
}
T(waveOutGetNumDevs) {
    UINT n = waveOutGetNumDevs();
    say("%d", n > 0);
    WAVEOUTCAPSW c;
    say("%u", waveOutGetDevCapsW(0, &c, sizeof c));
    say("%d %d %d", c.szPname[0] != 0, c.wChannels, (c.dwFormats & WAVE_FORMAT_4S16) != 0);
    say("%lx", c.dwSupport);
    say("mapper %u %x", waveOutGetDevCapsW(WAVE_MAPPER, &c, sizeof c), c.wChannels);
    say("too many %u", waveOutGetDevCapsW(n, &c, sizeof c));
    say("null %u", waveOutGetDevCapsW(0, NULL, 0));
}
T(waveInGetNumDevs) {
    UINT n = waveInGetNumDevs();
    WAVEINCAPSW c;
    say("%d", n < 32);
    say("too many %u", waveInGetDevCapsW(n, &c, sizeof c));
}
static volatile LONG opened, closed;
static void CALLBACK told(HWAVEOUT h, UINT what, DWORD_PTR x, DWORD_PTR a, DWORD_PTR b) {
    if (what == WOM_OPEN) opened += (int)x;
    if (what == WOM_CLOSE) closed += (int)x;
}
T(waveOutOpen) {
    HWAVEOUT h = NULL;
    WAVEFORMATEX f = cd(), odd = cd();
    say("ask %u", waveOutOpen(NULL, WAVE_MAPPER, &f, 0, 0, WAVE_FORMAT_QUERY));
    odd.wFormatTag = 0x7777;
    say("odd %u", waveOutOpen(NULL, WAVE_MAPPER, &odd, 0, 0, WAVE_FORMAT_QUERY));
    WAVEFORMATEX old = {WAVE_FORMAT_PCM, 1, 8000, 8000, 1, 8, 0};
    say("8 bit %u", waveOutOpen(NULL, WAVE_MAPPER, &old, 0, 0, WAVE_FORMAT_QUERY));
    WAVEFORMATEX fl = {3, 2, 48000, 48000 * 8, 8, 32, 0};
    say("float %u", waveOutOpen(NULL, WAVE_MAPPER, &fl, 0, 0, WAVE_FORMAT_QUERY));
    say("device 999 %u", waveOutOpen(&h, 999, &f, 0, 0, CALLBACK_NULL));
    say("null format %u", waveOutOpen(&h, WAVE_MAPPER, NULL, 0, 0, CALLBACK_NULL));
    say("open %u", waveOutOpen(&h, WAVE_MAPPER, &f, (DWORD_PTR)told, 1, CALLBACK_FUNCTION));
    say("%d", h != NULL);
    UINT id = 9;
    say("id %u", waveOutGetID(h, &id));
    say("close %u", waveOutClose(h));
    Sleep(50);
    say("told %ld %ld", opened, closed);
    HANDLE e = CreateEventA(NULL, 0, 0, NULL);
    say("event %u", waveOutOpen(&h, 0, &f, (DWORD_PTR)e, 0, CALLBACK_EVENT));
    say("%lu", WaitForSingleObject(e, 1000));
    waveOutClose(h);
    say("%lu", WaitForSingleObject(e, 1000));
    CloseHandle(e);
}
T(waveOutClose) {
    HWAVEOUT h = out();
    say("%u", waveOutClose(h));
    say("again %u", waveOutClose(h));
    say("null %u", waveOutClose(NULL));
}
T(waveOutPrepareHeader) {
    HWAVEOUT h = out();
    WAVEHDR w = {silence, sizeof silence};
    say("%u", waveOutPrepareHeader(h, &w, sizeof w));
    say("%lx", w.dwFlags);
    say("again %u", waveOutPrepareHeader(h, &w, sizeof w));
    waveOutUnprepareHeader(h, &w, sizeof w);
    say("size %u", waveOutPrepareHeader(h, &w, 4));
    say("null %u", waveOutPrepareHeader(h, NULL, sizeof w));
    say("no device %u", waveOutPrepareHeader(NULL, &w, sizeof w));
    waveOutClose(h);
}
T(waveOutUnprepareHeader) {
    HWAVEOUT h = out();
    WAVEHDR w = {silence, sizeof silence};
    waveOutPrepareHeader(h, &w, sizeof w);
    say("%u %lx", waveOutUnprepareHeader(h, &w, sizeof w), w.dwFlags);
    say("again %u", waveOutUnprepareHeader(h, &w, sizeof w));
    say("size %u", waveOutUnprepareHeader(h, &w, 4));
    say("no device %u", waveOutUnprepareHeader(NULL, &w, sizeof w));
    waveOutClose(h);
}
T(waveOutWrite) {
    HWAVEOUT h = out();
    WAVEHDR w = {silence, sizeof silence};
    say("not prepared %u", waveOutWrite(h, &w, sizeof w));
    say("size %u", waveOutWrite(h, &w, 4));
    say("null %u", waveOutWrite(h, NULL, sizeof w));
    say("no device %u", waveOutWrite(NULL, &w, sizeof w));
    waveOutClose(h);
}
T(waveOutReset) {
    HWAVEOUT h = out();
    say("%u", waveOutReset(h));
    MMTIME t = {TIME_BYTES};
    say("%u", waveOutGetPosition(h, &t, sizeof t));
    say("%u %lu", t.wType, t.u.cb);
    waveOutClose(h);
    say("null %u", waveOutReset(NULL));
}
T(waveOutPause) {
    HWAVEOUT h = out();
    say("%u", waveOutPause(h));
    say("%u", waveOutPause(h));
    waveOutClose(h);
    say("null %u", waveOutPause(NULL));
}
T(waveOutRestart) {
    HWAVEOUT h = out();
    waveOutPause(h);
    say("%u", waveOutRestart(h));
    say("%u", waveOutRestart(h));
    waveOutClose(h);
    say("null %u", waveOutRestart(NULL));
}
T(midiOutGetNumDevs) {
    say("%d", midiOutGetNumDevs() > 0);
}
T(midiOutGetDevCapsW) {
    MIDIOUTCAPSW c;
    say("%u", midiOutGetDevCapsW(0, &c, sizeof c));
    say("%ls %x %x %d %d %d %x %lx", c.szPname, c.wMid, c.wPid, c.wTechnology, c.wVoices, c.wNotes, c.wChannelMask, c.dwSupport);
    say("999: %u", midiOutGetDevCapsW(999, &c, sizeof c));
    say("null: %u", midiOutGetDevCapsW(0, NULL, sizeof c));
}
T(midiOutOpen) {
    HMIDIOUT h = NULL;
    say("%u", midiOutOpen(&h, MIDI_MAPPER, 0, 0, CALLBACK_NULL));
    say("%d", h != NULL);
    midiOutClose(h);
    say("999: %u", midiOutOpen(&h, 999, 0, 0, CALLBACK_NULL));
    say("null: %u", midiOutOpen(NULL, 0, 0, 0, CALLBACK_NULL));
}
T(midiOutClose) {
    HMIDIOUT h = synth();
    say("%u", midiOutClose(h));
    say("again %u", midiOutClose(h));
    say("null %u", midiOutClose(NULL));
}
T(midiOutShortMsg) { say("null %u", midiOutShortMsg(NULL, 0x7bb0)); }
T(midiOutLongMsg) {
    HMIDIOUT h = synth();
    char gm[] = {(char)0xf0, 0x7e, 0x7f, 9, 1, (char)0xf7};
    MIDIHDR m = {gm, sizeof gm};
    say("not prepared %u", midiOutLongMsg(h, &m, sizeof m));
    say("null %u", midiOutLongMsg(NULL, &m, sizeof m));
    midiOutClose(h);
}
T(midiOutPrepareHeader) {
    HMIDIOUT h = synth();
    char gm[] = {(char)0xf0, 0x7e, 0x7f, 9, 1, (char)0xf7};
    MIDIHDR m = {gm, sizeof gm};
    say("%u %lx", midiOutPrepareHeader(h, &m, sizeof m), m.dwFlags);
    say("again %u", midiOutPrepareHeader(h, &m, sizeof m));
    midiOutUnprepareHeader(h, &m, sizeof m);
    say("size %u", midiOutPrepareHeader(h, &m, 4));
    say("null %u", midiOutPrepareHeader(NULL, &m, sizeof m));
    midiOutClose(h);
}
T(midiOutUnprepareHeader) {
    HMIDIOUT h = synth();
    char gm[] = {(char)0xf0, 0x7e, 0x7f, 9, 1, (char)0xf7};
    MIDIHDR m = {gm, sizeof gm};
    midiOutPrepareHeader(h, &m, sizeof m);
    say("%u", midiOutUnprepareHeader(h, &m, sizeof m));
    say("%lx", m.dwFlags);
    say("again %u", midiOutUnprepareHeader(h, &m, sizeof m));
    say("null %u", midiOutUnprepareHeader(NULL, &m, sizeof m));
    midiOutClose(h);
}
T(midiOutReset) {
    HMIDIOUT h = synth();
    say("%u", midiOutReset(h));
    midiOutClose(h);
    say("null %u", midiOutReset(NULL));
}
T(midiInGetNumDevs) { say("%d", midiInGetNumDevs() < 64); }
T(midiInGetDevCapsW) {
    MIDIINCAPSW c;
    say("999: %u", midiInGetDevCapsW(999, &c, sizeof c));
}
T(midiInOpen) {
    HMIDIIN h = NULL;
    say("999: %u", midiInOpen(&h, 999, 0, 0, CALLBACK_NULL));
    say("null: %u", midiInOpen(NULL, 999, 0, 0, CALLBACK_NULL));
    say("function: %u", midiInOpen(&h, 999, 0, 0, CALLBACK_FUNCTION));
}
T(midiInClose) { say("null %u", midiInClose(NULL)); }
T(midiInStart) { say("null %u", midiInStart(NULL)); }
T(midiInReset) { say("null %u", midiInReset(NULL)); }
T(midiInPrepareHeader) {
    char b[64];
    MIDIHDR m = {b, sizeof b};
    say("null %u", midiInPrepareHeader(NULL, &m, sizeof m));
}
T(midiInUnprepareHeader) {
    char b[64];
    MIDIHDR m = {b, sizeof b};
    say("null %u", midiInUnprepareHeader(NULL, &m, sizeof m));
}
T(midiInAddBuffer) {
    char b[64];
    MIDIHDR m = {b, sizeof b};
    say("null %u", midiInAddBuffer(NULL, &m, sizeof m));
}
