# Firmwares Pico Keys compilés en mode émulation, pour tester sans matériel.
FROM debian:bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates build-essential cmake python3 pkg-config libssl-dev libpcsclite-dev
WORKDIR /src
ARG FW
ARG REF=
ARG EDDSA=1
RUN git clone --depth 1 ${REF:+--branch $REF} --recurse-submodules --shallow-submodules https://github.com/polhenarejos/$FW .
RUN apt-get install -y --no-install-recommends libtss2-dev
# L'autorité de Pico Keys est remplacée par celle des tests, pour essayer le rattachement à un coffre sans licence.
COPY vault_ca.py /vault_ca.py
RUN f=$(grep -rl 'picokeys_vault_ca_der\[\]' --include=vault.c .); test -z "$f" || python3 /vault_ca.py $f
RUN mkdir b && cd b && cmake -DENABLE_EMULATION=1 -DENABLE_EDDSA=$EDDSA .. && (make -j4 -k || true)
RUN mkdir /out && find b -maxdepth 1 -type f -executable -name 'pico_*' -exec cp {} /out/firmware \; && test -x /out/firmware
# Sans Ed448, Mbed-TLS est la version standard : comme `patch_esp` dans une image ESP32, y admettre X448.
COPY allow_x448.py /allow_x448.py
RUN if [ "$EDDSA" = 0 ]; then python3 /allow_x448.py /out/firmware; fi

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 libssl3 libtss2-esys-3.0.2-0 libtss2-tctildr0 libtss2-rc0 libtss2-mu0 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/firmware /firmware
COPY relay.py /relay.py
WORKDIR /data
CMD ["python3", "-u", "/relay.py"]
