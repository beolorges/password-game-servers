# Autor: Leonardo Borges de Oliveira
# Testes end-to-end: inicialização, interação, terminação, perda/corrupção/duplicação,
# clientes concorrentes e erros de protocolo.

import subprocess
import sys
import time
import socket
import struct
import select as _select
import threading

BASE_PORT = 15000

# ── Protocolo (duplicado de cli.py para uso nos testes diretos) ──────────────

HEL, TRY, RES, BYE, ERR = 1, 2, 3, 4, 5


def build_msg(tipo, seqnum, a_fields=None):
    seqbytes = struct.pack('!h', seqnum)
    if a_fields is None:
        raw = bytes([tipo, 0]) + seqbytes
    else:
        raw = bytes([tipo, 0]) + seqbytes + bytes(a_fields[:8])
    chk = 0
    for i, b in enumerate(raw):
        if i != 1:
            chk ^= b
    return raw[:1] + bytes([chk]) + raw[2:]


def parse_msg(data):
    if len(data) not in (4, 12):
        return None, 0, None, False
    tipo = data[0]
    seqnum = struct.unpack('!h', data[2:4])[0]
    a_fields = list(data[4:12]) if len(data) == 12 else None
    chk = 0
    for i, b in enumerate(data):
        if i != 1:
            chk ^= b
    return tipo, seqnum, a_fields, (chk == data[1])


# ── Proxy UDP para simular falhas de rede ────────────────────────────────────

class UDPProxy:
    """
    Senta entre cliente e servidor, aplicando regras por pacote:
      'forward'  — repassa normalmente
      'drop'     — descarta o pacote
      'corrupt'  — inverte bits do checksum antes de repassar
    Regras c2s aplicam-se a pacotes cliente→servidor; s2c ao sentido inverso.
    Após esgotar a lista de regras, todos os pacotes são repassados normalmente.
    """

    def __init__(self, proxy_port, target_host, target_port):
        self.target = (target_host, target_port)
        self.csock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.csock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.csock.bind(('127.0.0.1', proxy_port))
        self.ssock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._client_addr = None
        self._c2s = []
        self._s2c = []
        self._ci = self._si = 0
        self._running = False
        self._thread = None

    def set_rules(self, c2s_rules, s2c_rules):
        self._c2s = list(c2s_rules)
        self._s2c = list(s2c_rules)
        self._ci = self._si = 0

    def start(self):
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=2)
        for s in (self.csock, self.ssock):
            try:
                s.close()
            except OSError:
                pass

    def _rule(self, rules, idx_attr):
        idx = getattr(self, idx_attr)
        r = rules[idx] if idx < len(rules) else 'forward'
        setattr(self, idx_attr, idx + 1)
        return r

    def _apply(self, data, rule, sock, addr):
        if rule == 'forward':
            sock.sendto(data, addr)
        elif rule == 'corrupt':
            b = bytearray(data)
            b[1] ^= 0xFF
            sock.sendto(bytes(b), addr)
        # 'drop': nao faz nada

    def _run(self):
        while self._running:
            try:
                r, _, _ = _select.select([self.csock, self.ssock], [], [], 0.05)
            except Exception:
                break
            for s in r:
                try:
                    data, addr = s.recvfrom(1024)
                except OSError:
                    continue
                if s is self.csock:
                    self._client_addr = addr
                    self._apply(data, self._rule(self._c2s, '_ci'), self.ssock, self.target)
                elif self._client_addr:
                    self._apply(data, self._rule(self._s2c, '_si'), self.csock, self._client_addr)


# ── Helpers ──────────────────────────────────────────────────────────────────

def start_server(port, password, nt):
    return subprocess.Popen(
        [sys.executable, 'srv.py', str(port), password, str(nt)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def run_client(port, stdin_data, timeout=15):
    r = subprocess.run(
        [sys.executable, 'cli.py', 'localhost', str(port)],
        input=stdin_data, capture_output=True, text=True, timeout=timeout,
    )
    return r.stdout


def check(name, actual, expected):
    if actual == expected:
        print(f'[PASS] {name}')
        return True
    print(f'[FAIL] {name}')
    print(f'  esperado: {repr(expected)}')
    print(f'  obtido:   {repr(actual)}')
    return False


def run_test(name, port, password, nt, client_inputs, expected_outputs, natural_exit=False):
    """Inicia servidor, executa clientes em sequência e compara saídas."""
    srv = start_server(port, password, nt)
    time.sleep(0.15)
    passed = True
    try:
        for i, (stdin_data, expected) in enumerate(zip(client_inputs, expected_outputs)):
            actual = run_client(port, stdin_data)
            if actual != expected:
                passed = False
                print(f'[FAIL] {name}')
                print(f'  cliente {i + 1} esperado: {repr(expected)}')
                print(f'  cliente {i + 1} obtido:   {repr(actual)}')
    except subprocess.TimeoutExpired:
        passed = False
        print(f'[FAIL] {name} — timeout no cliente')
    finally:
        if natural_exit:
            try:
                srv.wait(timeout=4)
            except subprocess.TimeoutExpired:
                passed = False
                print(f'[FAIL] {name} — servidor nao terminou apos 2 BYEs')
                srv.terminate()
        else:
            srv.terminate()
        srv.wait(timeout=2)

    if passed:
        print(f'[PASS] {name}')
    return passed


def run_proxy_test(name, srv_port, proxy_port, password, nt,
                   stdin_data, expected_output, c2s_rules, s2c_rules):
    """Inicia servidor + proxy, executa cliente via proxy e compara saída."""
    srv = start_server(srv_port, password, nt)
    proxy = UDPProxy(proxy_port, '127.0.0.1', srv_port)
    proxy.set_rules(c2s_rules, s2c_rules)
    proxy.start()
    time.sleep(0.15)
    passed = True
    try:
        actual = run_client(proxy_port, stdin_data)
        passed = check(name, actual, expected_output)
    except subprocess.TimeoutExpired:
        passed = False
        print(f'[FAIL] {name} — timeout no cliente')
    finally:
        proxy.stop()
        srv.terminate()
        srv.wait(timeout=2)
    return passed


def raw_exchange(server_addr, messages):
    """Envia uma sequência de mensagens brutas e coleta as respostas."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    responses = []
    for msg in messages:
        sock.sendto(msg, server_addr)
        try:
            data, _ = sock.recvfrom(1024)
            responses.append(parse_msg(data))
        except socket.timeout:
            responses.append((None, 0, None, False))
    sock.close()
    return responses


# ── Testes ────────────────────────────────────────────────────────────────────

def main():
    results = []
    p = BASE_PORT  # contador de portas

    # ── 1. Fluxo básico ──────────────────────────────────────────────────────

    results.append(run_test(
        '1. Exemplo do enunciado (senha=2345, NT=6)',
        p, '2345', 6,
        ['2154\n2495\n2745\n2345\n'],
        ['NA=4 NT=6\n1(5) *-++\n2(4) *+-*\n3(3) *-**\n4(2) ****\nSenha=2345\n'],
    ))
    p += 1

    results.append(run_test(
        '2. Acerta na primeira tentativa (senha=1234, NT=5)',
        p, '1234', 5,
        ['1234\n'],
        ['NA=4 NT=5\n1(4) ****\nSenha=1234\n'],
    ))
    p += 1

    results.append(run_test(
        '3. Esgota tentativas sem acertar (senha=1234, NT=3)',
        p, '1234', 3,
        ['5678\n9012\n3456\n'],
        ['NA=4 NT=3\n1(2) ----\n2(1) --++\n3(0) ++--\nSenha=1234\n'],
    ))
    p += 1

    results.append(run_test(
        '4. EOF imediato sem palpites (senha=5678, NT=5)',
        p, '5678', 5,
        [''],
        ['NA=4 NT=5\nSenha=5678\n'],
    ))
    p += 1

    results.append(run_test(
        '5. Palpite invalido com RETRY — digito repetido (senha=1234, NT=5)',
        p, '1234', 5,
        ['1123\n1234\n'],
        ['NA=4 NT=5\nRETRY 1\n1(4) ****\nSenha=1234\n'],
    ))
    p += 1

    results.append(run_test(
        '6. Senha com 8 digitos (senha=12345678, NT=3)',
        p, '12345678', 3,
        ['12345678\n'],
        ['NA=8 NT=3\n1(2) ********\nSenha=12345678\n'],
    ))
    p += 1

    # pos0:1=1*, pos1:5≠2 5∈12345→+, pos2:4≠3 4∈12345→+, pos3:3≠4 3∈12345→+, pos4:2≠5 2∈12345→+
    results.append(run_test(
        '7. Senha com 5 digitos, palpite parcial (senha=12345, NT=4)',
        p, '12345', 4,
        ['15432\n12345\n'],
        ['NA=5 NT=4\n1(3) *++++\n2(2) *****\nSenha=12345\n'],
    ))
    p += 1

    results.append(run_test(
        '8. Dois clientes sequenciais — servidor termina apos 2 BYEs',
        p, '9876', 5,
        ['9876\n', ''],
        ['NA=4 NT=5\n1(4) ****\nSenha=9876\n', 'NA=4 NT=5\nSenha=9876\n'],
        natural_exit=True,
    ))
    p += 1

    # Senha aleatoria: so valida formato e ausencia de repeticoes
    srv = start_server(p, '0000', 5)
    time.sleep(0.15)
    try:
        actual = run_client(p, '')
    except subprocess.TimeoutExpired:
        actual = ''
    finally:
        srv.terminate()
        srv.wait(timeout=2)
    lines = actual.strip().splitlines()
    senha_str = lines[1][len('Senha='):] if len(lines) == 2 else ''
    ok = (
        len(lines) == 2
        and lines[0] == 'NA=4 NT=5'
        and lines[1].startswith('Senha=')
        and len(senha_str) == 4
        and senha_str.isdigit()
        and len(set(senha_str)) == 4
    )
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] 9. Senha aleatoria de 4 digitos (0000)")
    if not ok:
        print(f'  obtido: {repr(actual)}')
    p += 1

    # ── 2. Retransmissão (stop-and-wait) ─────────────────────────────────────
    # O proxy dropa a 1a resposta; o cliente retransmite e obtém a 2a.

    results.append(run_proxy_test(
        '10. Perda da resposta ao TRY — cliente retransmite',
        p, p + 1, '2345', 6,
        '2345\n',
        'NA=4 NT=6\n1(5) ****\nSenha=2345\n',
        c2s_rules=[],                  # cliente->servidor: sempre repassa
        s2c_rules=['forward', 'drop', 'forward', 'forward'],
        # HEL-resp ok, TRY-resp dropado, retransmissao ok, BYE-resp ok
    ))
    p += 2

    results.append(run_proxy_test(
        '11. Perda da resposta ao HEL — cliente retransmite HEL',
        p, p + 1, '1234', 5,
        '1234\n',
        'NA=4 NT=5\n1(4) ****\nSenha=1234\n',
        c2s_rules=[],
        s2c_rules=['drop', 'forward', 'forward', 'forward'],
        # HEL-resp dropado, retransmissao ok, TRY-resp ok, BYE-resp ok
    ))
    p += 2

    # ── 3. Corrupção ─────────────────────────────────────────────────────────
    # O proxy corrompe o checksum da 1a resposta; o cliente descarta e
    # aguarda timeout, depois retransmite.

    results.append(run_proxy_test(
        '12. Resposta ao TRY corrompida — cliente descarta e retransmite',
        p, p + 1, '2345', 6,
        '2345\n',
        'NA=4 NT=6\n1(5) ****\nSenha=2345\n',
        c2s_rules=[],
        s2c_rules=['forward', 'corrupt', 'forward', 'forward'],
    ))
    p += 2

    results.append(run_proxy_test(
        '13. Resposta ao HEL corrompida — cliente descarta e retransmite',
        p, p + 1, '1234', 5,
        '1234\n',
        'NA=4 NT=5\n1(4) ****\nSenha=1234\n',
        c2s_rules=[],
        s2c_rules=['corrupt', 'forward', 'forward', 'forward'],
    ))
    p += 2

    # ── 4. Duplicação ─────────────────────────────────────────────────────────
    # Envia o mesmo TRY duas vezes ao servidor via socket direto e verifica
    # que o servidor retransmite a mesma resposta (sem avançar o estado).

    srv = start_server(p, '1234', 10)
    time.sleep(0.15)
    addr = ('127.0.0.1', p)

    hel = build_msg(HEL, 0)
    try1 = build_msg(TRY, 1, [1, 2, 3, 4, 0, 0, 0, 0])
    try2 = build_msg(TRY, 2, [5, 6, 7, 8, 0, 0, 0, 0])
    bye = build_msg(BYE, 2)

    resp = raw_exchange(addr, [hel, try1, try1, try2, bye])
    # resp[1] e resp[2] devem ser identicos (servidor reenvio)
    ok14 = (
        resp[1][0] == RES and resp[2][0] == RES   # ambos sao RES
        and resp[1][1] == resp[2][1]               # mesmo SEQNUM (tentativas restantes)
        and resp[1][2] == resp[2][2]               # mesmo padrao
        and resp[3][0] == RES                      # TRY(2) aceito normalmente
        and resp[4][0] == RES and resp[4][1] == -1 # BYE respondido
    )
    srv.terminate()
    srv.wait(timeout=2)
    results.append(ok14)
    print(f"[{'PASS' if ok14 else 'FAIL'}] 14. TRY duplicado — servidor retransmite mesma resposta")
    if not ok14:
        for i, r in enumerate(resp):
            print(f'  resp[{i}]: {r}')
    p += 1

    # ── 5. Erros de protocolo ─────────────────────────────────────────────────
    # Cada sub-teste usa um socket diferente (porta efêmera distinta),
    # portanto o servidor trata cada um como cliente novo.

    srv = start_server(p, '1234', 10)
    time.sleep(0.15)
    addr = ('127.0.0.1', p)
    proto_ok = True
    failures = []

    def proto_check(label, cond):
        nonlocal proto_ok
        if not cond:
            proto_ok = False
            failures.append(label)

    # 15a. TRY antes de HEL → ERR(SEQNUM=0)
    r = raw_exchange(addr, [build_msg(TRY, 1, [1, 2, 3, 4, 0, 0, 0, 0])])
    proto_check('TRY antes de HEL', r[0][0] == ERR and r[0][1] == 0)

    # 15b. HEL com SEQNUM != 0 → ERR(0)
    r = raw_exchange(addr, [build_msg(HEL, 5)])
    proto_check('HEL com SEQNUM=5', r[0][0] == ERR and r[0][1] == 0)

    # 15c. BYE antes de HEL → ERR(0)
    r = raw_exchange(addr, [build_msg(BYE, 0)])
    proto_check('BYE antes de HEL', r[0][0] == ERR and r[0][1] == 0)

    # 15d. SEQNUM pulado no TRY (envia 1, depois manda 3 sem o 2) → ERR(0)
    sock_tmp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock_tmp.settimeout(2.0)
    resps_d = []
    for msg in [build_msg(HEL, 0),
                build_msg(TRY, 1, [5, 6, 7, 8, 0, 0, 0, 0]),
                build_msg(TRY, 3, [1, 2, 3, 4, 0, 0, 0, 0])]:
        sock_tmp.sendto(msg, addr)
        try:
            d, _ = sock_tmp.recvfrom(1024)
            resps_d.append(parse_msg(d))
        except socket.timeout:
            resps_d.append((None, 0, None, False))
    sock_tmp.close()
    proto_check('SEQNUM pulado (1→3)',
                resps_d[0][0] == RES              # HEL ok
                and resps_d[1][0] == RES           # TRY(1) ok
                and resps_d[2][0] == ERR and resps_d[2][1] == 0)  # TRY(3) ERR

    # 15e. Mensagem com checksum corrompido → ERR(0)
    bad = bytearray(build_msg(HEL, 0))
    bad[1] ^= 0xFF
    r = raw_exchange(addr, [bytes(bad)])
    proto_check('Checksum invalido', r[0][0] == ERR and r[0][1] == 0)

    # 15f. HEL reenviado apos jogo iniciado → resposta inicial (RES com ????)
    sock_tmp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock_tmp.settimeout(2.0)
    resps_f = []
    for msg in [build_msg(HEL, 0), build_msg(HEL, 0)]:
        sock_tmp.sendto(msg, addr)
        try:
            d, _ = sock_tmp.recvfrom(1024)
            resps_f.append(parse_msg(d))
        except socket.timeout:
            resps_f.append((None, 0, None, False))
    sock_tmp.close()
    proto_check('HEL duplicado apos IN_GAME',
                resps_f[0][0] == RES and resps_f[1][0] == RES
                and resps_f[0][1:] == resps_f[1][1:])  # mesma resposta

    srv.terminate()
    srv.wait(timeout=2)
    results.append(proto_ok)
    status = 'PASS' if proto_ok else 'FAIL'
    print(f'[{status}] 15. Erros de protocolo')
    for f in failures:
        print(f'  falhou: {f}')
    p += 1

    # ── 6. Clientes concorrentes ─────────────────────────────────────────────
    # Dois clientes rodam simultaneamente no mesmo servidor.
    # 5678 vs 1234: todos ausentes → ----; 1234 → ****

    srv = start_server(p, '1234', 10)
    time.sleep(0.15)

    out = [None, None]

    def _cli(idx, stdin_data):
        try:
            out[idx] = run_client(p, stdin_data)
        except subprocess.TimeoutExpired:
            out[idx] = ''

    t1 = threading.Thread(target=_cli, args=(0, '1234\n'))
    t2 = threading.Thread(target=_cli, args=(1, '5678\n1234\n'))
    t1.start()
    t2.start()
    t1.join(timeout=15)
    t2.join(timeout=15)
    srv.terminate()
    srv.wait(timeout=2)

    ok_c1 = out[0] == 'NA=4 NT=10\n1(9) ****\nSenha=1234\n'
    ok_c2 = out[1] == 'NA=4 NT=10\n1(9) ----\n2(8) ****\nSenha=1234\n'
    ok16 = ok_c1 and ok_c2
    results.append(ok16)
    print(f"[{'PASS' if ok16 else 'FAIL'}] 16. Clientes concorrentes")
    if not ok_c1:
        print(f'  cliente 1 esperado: {repr("NA=4 NT=10\\n1(9) ****\\nSenha=1234\\n")}')
        print(f'  cliente 1 obtido:   {repr(out[0])}')
    if not ok_c2:
        print(f'  cliente 2 esperado: {repr("NA=4 NT=10\\n1(9) ----\\n2(8) ****\\nSenha=1234\\n")}')
        print(f'  cliente 2 obtido:   {repr(out[1])}')
    p += 1

    # ── Sumário ──────────────────────────────────────────────────────────────
    total = len(results)
    passed = sum(results)
    print(f'\n{passed}/{total} testes passaram')
    sys.exit(0 if passed == total else 1)


if __name__ == '__main__':
    main()
