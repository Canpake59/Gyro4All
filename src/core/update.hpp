#pragma once
// Updates from the project's GitHub releases (UpdateCheck=1, the default). At start a background thread asks GitHub
// for the latest release (UpdateRepo=, default gfgerard/Gyro4All); a newer one is shown in the Gyro4All settings window
// (F10, then the cog) with a notice. Nothing is downloaded until the player clicks Update there: then the release zip
// for this build (x64 or x86) is downloaded, checked against the SHA-256 GitHub publishes for it, unpacked with
// Windows' own tar.exe and put in place. Files in use (the proxy DLL, gyrolib.dll, gyro4all.dll) can't be overwritten
// but can be renamed: the old ones become *.g4a-old and are deleted at the next start, which runs the new version.
// Gyro4All.ini and gyrolib.ini are never in a release and never touched; a shipped profile the player changed is
// copied to profiles\backup-v<old version>\ before it is replaced.
#include <string>

namespace gyro4all::update {

// DllMain, after settings::configure: deletes what a previous update left (*.g4a-old, the download folder), then
// starts the background check unless UpdateCheck=0.
void start();

// The settings window's view through its settings access (panel_host.cpp): keys starting with "Update.".
// get: Update.State (off, checking, uptodate, available, installing, installed, failed), Update.Version (the latest
// release), Update.Current (this build), Update.Error (why it failed). set: Update.Install=1 (download and install the
// latest), Update.Skip=1 (no notice for this version again: UpdateSkipVersion=), Update.Retry=1 (check again).
bool is_key(const char* key);
bool panel_get(const char* key, std::string& out);
void panel_set(const char* key, const char* value);

}  // namespace gyro4all::update
