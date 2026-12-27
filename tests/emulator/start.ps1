# Compile (si besoin) puis lance les firmwares émulés, joignables seulement depuis ce PC.
$ErrorActionPreference = 'Stop'
$port = 9101
foreach ($emu in 'pico-fido 1', 'pico-hsm 1', 'pico-openpgp 1', 'pico-fido 0', 'pico-fido 1 v8.0') {
    # L'avant-dernier est compilé sans Ed448, comme les images officielles pour ESP32. Le dernier a le défaut du verrou que PicoDesk répare.
    $fw, $eddsa, $ref = $emu -split ' '
    $tag = if ($ref) { $ref } elseif ($fw -eq 'pico-fido') { 'r84' } else { 'ca' }
    $image = "picodesk-emu-${fw}:$tag-eddsa$eddsa"
    $name = if ($eddsa -eq '1') { "picodesk-$fw" } else { "picodesk-$fw-plain" }
    if ($ref) { $name = "picodesk-$fw-v8" }
    docker image inspect $image *> $null
    if ($LASTEXITCODE) { docker build -q -t $image --build-arg "FW=$fw" --build-arg "EDDSA=$eddsa" --build-arg "REF=$ref" $PSScriptRoot }
    docker rm -f $name *> $null
    docker run -d --name $name -p "127.0.0.1:${port}:9000" $image
    $port++
}
