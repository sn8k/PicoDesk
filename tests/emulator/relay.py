"""Relie le firmware émulé (qui se connecte en client sur 35963) à un port TCP public.

Trame : longueur sur 2 octets (big-endian) puis données, dans les deux sens.
Chaque nouveau client redémarre le firmware ; un client qui envoie d'abord
b"RESET" repart d'une mémoire flash vierge.
"""
import os, socket, subprocess, threading

card_srv = socket.create_server(("127.0.0.1", 35963))
pub = socket.create_server(("0.0.0.0", 9000))
fw = None


def pump(a, b):
    try:
        while (d := a.recv(65536)):
            b.sendall(d)
    except OSError:
        pass
    for s in (a, b):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


while True:
    cli, _ = pub.accept()
    cli.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    hello = cli.recv(5, socket.MSG_WAITALL)
    if fw:
        fw.kill()
        fw.wait()
    if hello == b"RESET" and os.path.exists("memory.flash"):
        os.remove("memory.flash")
    fw = subprocess.Popen(["/firmware"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    card, _ = card_srv.accept()
    card.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    cli.sendall(b"READY")
    t = threading.Thread(target=pump, args=(card, cli), daemon=True)
    t.start()
    pump(cli, card)
    t.join(2)
    cli.close()
    card.close()
