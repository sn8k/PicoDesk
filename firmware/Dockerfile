# Compile Pico FIDO pour ESP32-S3 depuis le dépôt d'origine, avec les mêmes options que les images officielles.
FROM espressif/idf:v5.5.4 AS build
ARG REF
WORKDIR /src
RUN git clone -q https://github.com/polhenarejos/pico-fido . && git checkout -q "$REF" && git submodule update -q --init --recursive
SHELL ["/bin/bash", "-c"]
RUN . $IDF_PATH/export.sh >/dev/null && idf.py set-target esp32s3 && idf.py all && idf.py size
RUN . $IDF_PATH/export.sh >/dev/null && mkdir /out && cd build && python -m esptool --chip esp32s3 merge_bin -o /out/firmware.bin @flash_args \
 && cd .. && cp build/config/sdkconfig.h /out/ && cp dependencies.lock /out/ 2>/dev/null; \
    { echo "pico-fido $(git rev-parse HEAD)"; git submodule status --recursive; \
      for d in pico-keys-sdk/third-party/*/; do echo "$(basename $d) $(git -C $d rev-parse HEAD)"; done; } > /out/sources.txt; test -s /out/firmware.bin

FROM scratch
COPY --from=build /out/ /
