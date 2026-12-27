"""Autorité de certification réservée aux tests : elle remplace celle de Pico Keys dans les firmwares émulés.

`python vault_ca.py <fichier vault.c>` fait le remplacement pendant la compilation de l'image.
Les vraies clés refusent les certificats signés ici.
"""
import re
import sys

# Clé publique de test, sans valeur : la clé privée est dans tests/data/test.authority.
CA_DER = bytes.fromhex("308201eb30820190a0030201020214406f985f321696384d3336f28ab1e60a06f2d8f3300a06082a8648ce3d040302304131233021060355040a0c1a3135396131313062313865613535653634353735366134326333311a301806035504030c115069636f4465736b205661756c74204341301e170d3030303130313030303030305a170d3436313232313230333131365a304131233021060355040a0c1a3135396131313062313865613535653634353735366134326333311a301806035504030c115069636f4465736b205661756c742043413059301306072a8648ce3d020106082a8648ce3d03010703420004d360332fad9bc83afaff4a740de8a516bf1b8fb3fde360ff1d03979c1f943ee2e8a66007fd276b0271265c6db092c4a0c5eb8c45fdc436502c8a095f5d5745f2a3663064301f0603551d230418301680143498b1868ab83c7ef91bbde39b0da69cdb72b00b30120603551d130101ff040830060101ff020100300e0603551d0f0101ff040403020106301d0603551d0e041604143498b1868ab83c7ef91bbde39b0da69cdb72b00b300a06082a8648ce3d0403020349003046022100cb238dbda8f5fdb1984e72018bc70c16926f5d8c76a215ef2fff6c1ad4994c9502210085a2866e9a7631fc6923fdc5d9b5cbe268a9c9a83a0c03510f2f64efecbbbeee")

if __name__ == "__main__":
    src = open(sys.argv[1]).read()
    body = "static const uint8_t picokeys_vault_ca_der[] = {" + ",".join(map(str, CA_DER)) + "};"
    src, n = re.subn(r"static const uint8_t picokeys_vault_ca_der\[\] = \{.*?\};", body, src, flags=re.S)
    assert n == 1, "certificat racine introuvable dans vault.c"
    open(sys.argv[1], "w").write(src)
