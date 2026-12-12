# Fixture assets

`base.mp4` is the unsigned video every MP4 fixture starts from: two seconds of ffmpeg's `testsrc2` pattern and a 440 Hz tone, made with:

```sh
ffmpeg -f lavfi -i testsrc2=size=160x120:rate=15:duration=2 \
  -f lavfi -i "sine=frequency=440:duration=2:sample_rate=16000" \
  -c:v libx264 -profile:v baseline -pix_fmt yuv420p -preset medium -crf 30 \
  -g 10 -keyint_min 10 -sc_threshold 0 -c:a aac -b:a 32k -ac 1 \
  -map_metadata -1 -fflags +bitexact -flags:v +bitexact -flags:a +bitexact -shortest base.mp4
```

`base.mov` and `base-fragmented.mp4` hold the same video and audio in a QuickTime MOV and in a fragmented MP4:

```sh
ffmpeg -i base.mp4 -map 0 -c copy -f mov -fflags +bitexact -map_metadata -1 base.mov
ffmpeg -i base.mp4 -map 0 -c copy -movflags +frag_keyframe+empty_moov+default_base_moof \
  -fflags +bitexact -map_metadata -1 base-fragmented.mp4
```

These files are generated content with no third-party material, released under the project's Apache-2.0 licence. They are kept in the package so making fixtures needs no video or audio encoder.

`base.mp3`, `base.flac` and `base.m4a` are the unsigned audio every MP3, FLAC and M4A fixture starts from: two seconds of a 440 Hz tone, joined by a 660 Hz tone after one second, made with:

```sh
SRC='aevalsrc=0.4*sin(2*PI*440*t)+0.2*sin(2*PI*660*t)*gt(t\,1):s=44100:d=2'
ffmpeg -f lavfi -i "$SRC" -c:a libmp3lame -b:a 64k -ac 1 -map_metadata -1 -id3v2_version 0 \
  -fflags +bitexact -flags:a +bitexact base.mp3
ffmpeg -f lavfi -i "$SRC" -c:a flac -sample_fmt s16 -ac 1 -ar 22050 -map_metadata -1 \
  -fflags +bitexact -flags:a +bitexact base.flac
ffmpeg -f lavfi -i "$SRC" -c:a aac -b:a 32k -ac 1 -map_metadata -1 \
  -fflags +bitexact -flags:a +bitexact -f ipod base.m4a
```

The WAV fixtures need no asset: the generator writes the PCM itself (`syntheticWav`).
