# Fixture assets

`base.mp4` is the unsigned video every MP4 fixture starts from: two seconds of ffmpeg's `testsrc2` pattern and a 440 Hz tone, made with:

```sh
ffmpeg -f lavfi -i testsrc2=size=160x120:rate=15:duration=2 \
  -f lavfi -i "sine=frequency=440:duration=2:sample_rate=16000" \
  -c:v libx264 -profile:v baseline -pix_fmt yuv420p -preset medium -crf 30 \
  -g 10 -keyint_min 10 -sc_threshold 0 -c:a aac -b:a 32k -ac 1 \
  -map_metadata -1 -fflags +bitexact -flags:v +bitexact -flags:a +bitexact -shortest base.mp4
```

It is generated content with no third-party material, released under the project's Apache-2.0 licence. It is kept in the package so making fixtures needs no video encoder.
