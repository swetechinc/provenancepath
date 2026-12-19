"""Writes the ISCC Audio-Code and Video-Code vectors that packages/softbinding tests against.

Developer tool, not part of the packages. Needs Python with iscc-core 1.5.0 and
iscc-sdk 0.9.7 (python -m pip install iscc-core==1.5.0 iscc-sdk==0.9.7), and
ffmpeg and fpcalc on the PATH. iscc-sdk normally downloads its own ffmpeg and
fpcalc; this script points it at the local ones instead, so the vectors record
which versions made them. Run from the repository root:

    python scripts/iscc-av-vectors.py

It makes a few short audio and video files with ffmpeg, extracts their
features with iscc-sdk's own functions (fpcalc for the Chromaprint vector,
ffmpeg's signature filter for the MPEG-7 frame signatures), and stores the
files, the raw features and the 256-bit codes from iscc-sdk (iscc-lib) and
iscc-core, which must agree. Other ffmpeg or x264 versions write other bytes,
so running it again changes the media files and their codes.
"""
import base64, json, os, shutil, subprocess

import iscc_core as ic
import iscc_sdk as idk
import iscc_sdk.tools as tools
import iscc_lib as il

OUT = os.path.join("packages", "softbinding", "test", "vectors", "av")
os.makedirs(OUT, exist_ok=True)

FFMPEG = shutil.which("ffmpeg")
FPCALC = shutil.which("fpcalc")
if not FFMPEG or not FPCALC:
    raise SystemExit("needs ffmpeg and fpcalc on the PATH")
tools.ffmpeg_bin = lambda: FFMPEG
tools.fpcalc_bin = lambda: FPCALC
idk.sdk_opts.extract_meta = False
idk.sdk_opts.create_thumb = False


def ffmpeg(*args):
    subprocess.run([FFMPEG, "-nostdin", "-loglevel", "error", "-y", *args], check=True)


# A melody of stepped and gliding tones, mono: enough change for Chromaprint to work on.
MELODY = "aevalsrc=0.5*sin(2*PI*t*(330+110*floor(mod(t*3\\,4))))+0.3*sin(2*PI*t*(523+40*sin(2*PI*t*0.7)))*gt(mod(t\\,1)\\,0.4):s=11025:d=5"
VIDEO = "testsrc2=size=160x120:rate=15:duration=4"
TONE = "sine=frequency=440:duration=4:sample_rate=22050"


def out(name):
    return os.path.join(OUT, name)


ffmpeg("-f", "lavfi", "-i", MELODY, "-ac", "1", "-sample_fmt", "s16", "-c:a", "flac", out("audio.flac"))
ffmpeg("-i", out("audio.flac"), "-c:a", "pcm_s16le", out("audio.wav"))
ffmpeg("-i", out("audio.flac"), "-c:a", "libmp3lame", "-b:a", "64k", out("audio.mp3"))
ffmpeg("-i", out("audio.flac"), "-c:a", "aac", "-b:a", "64k", out("audio.m4a"))
ffmpeg("-i", out("audio.flac"), "-c:a", "aac", "-b:a", "64k", "-brand", "isom", out("audio-only.mp4"))
x264 = ["-c:v", "libx264", "-pix_fmt", "yuv420p", "-preset", "medium", "-crf", "28", "-g", "15"]
ffmpeg("-f", "lavfi", "-i", VIDEO, *x264, "-an", out("video-silent.mp4"))
ffmpeg("-f", "lavfi", "-i", VIDEO, "-f", "lavfi", "-i", TONE, *x264, "-c:a", "aac", "-b:a", "48k", "-shortest", out("video.mp4"))
ffmpeg("-i", out("video.mp4"), "-c", "copy", "-f", "mov", out("video.mov"))


def version(cmd):
    return subprocess.run(cmd, capture_output=True, text=True).stdout.splitlines()[0].strip()


vectors = {
    "source": f"iscc-core {ic.__version__}, iscc-sdk {idk.__version__}, iscc-lib {il.__version__}",
    "tools": {"ffmpeg": version([FFMPEG, "-version"]), "fpcalc": version([FPCALC, "-version"])},
    "files": [],
}

for name, kind in [
    ("audio.flac", "audio"),
    ("audio.wav", "audio"),
    ("audio.mp3", "audio"),
    ("audio.m4a", "audio"),
    ("audio-only.mp4", "audio"),
    ("video.mp4", "video"),
    ("video-silent.mp4", "video"),
    ("video.mov", "video"),
]:
    path = out(name)
    entry = {"file": name, "kind": kind}
    if kind == "audio":
        cv = idk.audio_features_extract(path)["fingerprint"]
        entry["chromaprint"] = cv
        entry["iscc"] = ic.gen_audio_code_v0(cv, bits=256)["iscc"]
        # code_audio runs fpcalc itself; MP4 files are video to iscc-sdk, so this calls the audio path directly.
        sdk = idk.code_audio(path, bits=256).iscc
    else:
        sig = idk.video_mp7sig_extract(path)
        frames = [tuple(f.vector.tolist()) for f in idk.read_mp7_signature(sig)]
        entry["mp7sig"] = base64.b64encode(sig).decode()
        entry["frames"] = len(frames)
        entry["iscc"] = ic.gen_video_code_v0(frames, bits=256)["iscc"]
        sdk = idk.code_video(path, bits=256).iscc
    if sdk != entry["iscc"]:
        raise SystemExit(f"{name}: iscc-sdk gives {sdk}, iscc-core gives {entry['iscc']}")
    vectors["files"].append(entry)
    print(name, entry["iscc"])

with open(os.path.join(OUT, "iscc-av-vectors.json"), "w") as f:
    json.dump(vectors, f, indent=1)
print("wrote", len(vectors["files"]), "files and", os.path.join(OUT, "iscc-av-vectors.json"))
