# Autor: Leonardo Borges de Oliveira

import socket
import struct
import sys
import time

HEL, TRY, RES, BYE, ERR = 1, 2, 3, 4, 5

TIMEOUT_SEC = 1.0   # janela de espera do stop-and-wait antes de retransmitir
MAX_RETRIES = 3     # número máximo de retransmissões por mensagem
UDP_BUFSIZE = 1024  # mensagens do protocolo têm no máximo 12 bytes


def build_msg(tipo, seqnum, a_fields=None):
    """Serializa uma mensagem do protocolo em bytes.

    Mensagens curtas (HEL, BYE, ERR) têm 4 bytes; mensagens longas
    (TRY, RES) têm 12 bytes, com os 8 campos A1..A8 adicionais.
    O byte de checksum é calculado como XOR de todos os demais bytes.

    Args:
        tipo: Identificador do tipo de mensagem (HEL, TRY, RES, BYE ou ERR).
        seqnum: Número de sequência; suporta -1 (resposta ao BYE).
        a_fields: Lista de 8 inteiros para os campos A1..A8. Omitir em
            mensagens sem payload (HEL, BYE, ERR).

    Returns:
        Bytes da mensagem com checksum preenchido.
    """
    # '!' garante que os bytes saem na ordem que a rede espera (big-endian,
    # byte mais significativo primeiro); 'h' usa inteiro com sinal porque o
    # servidor manda SEQNUM=-1 na resposta ao BYE
    seqbytes = struct.pack('!h', seqnum)
    if a_fields is None:
        raw = bytes([tipo, 0]) + seqbytes
    else:
        raw = bytes([tipo, 0]) + seqbytes + bytes(a_fields[:8])
    chk = 0
    for i, b in enumerate(raw):
        if i != 1:  # índice 1 é o próprio byte de checksum; exclui do XOR
            chk ^= b
    return raw[:1] + bytes([chk]) + raw[2:]


def parse_msg(data):
    """Desserializa um datagrama recebido e valida seu checksum.

    Args:
        data: Bytes recebidos pelo socket UDP.

    Returns:
        Tupla (tipo, seqnum, a_fields, valid). valid é False se o checksum
        não bater ou se o tamanho for inválido. a_fields é None em
        mensagens de 4 bytes.
    """
    if len(data) not in (4, 12):
        return None, 0, None, False
    tipo = data[0]
    # mesma formatação do pack: converte os bytes recebidos de volta para inteiro com sinal
    seqnum = struct.unpack('!h', data[2:4])[0]
    a_fields = list(data[4:12]) if len(data) == 12 else None
    chk = 0
    for i, b in enumerate(data):
        if i != 1:
            chk ^= b
    return tipo, seqnum, a_fields, (chk == data[1])


def make_udp_socket():
    """Cria e configura o socket UDP do cliente.

    Returns:
        Socket UDP (AF_INET/SOCK_DGRAM) com timeout de TIMEOUT_SEC,
        necessário para o mecanismo stop-and-wait.
    """
    # SOCK_DGRAM cria um socket UDP — sem conexão estabelecida, sem garantia de entrega
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(TIMEOUT_SEC)
    return sock


def send_and_receive(sock, server, msg):
    """Envia uma mensagem e aguarda resposta com retransmissão automática.

    Implementa stop-and-wait: reenvia após TIMEOUT_SEC sem resposta válida,
    até MAX_RETRIES tentativas. Encerra o programa com "NO RES" se
    nenhuma resposta for recebida após todas as tentativas.

    Pacotes com checksum inválido são descartados sem reiniciar o
    temporizador, evitando espera indefinida por respostas corrompidas.

    Args:
        sock: Socket UDP configurado com timeout.
        server: Tupla (host, porta) do servidor.
        msg: Bytes da mensagem a enviar.

    Returns:
        Bytes da primeira resposta válida recebida.

    Raises:
        SystemExit: Após MAX_RETRIES tentativas sem resposta.
    """
    for _ in range(MAX_RETRIES):
        sock.sendto(msg, server)
        deadline = time.time() + TIMEOUT_SEC  # prazo absoluto para esta tentativa
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            sock.settimeout(max(0.01, remaining))
            try:
                data, _ = sock.recvfrom(UDP_BUFSIZE)
                _, _, _, valid = parse_msg(data)
                if valid:
                    sock.settimeout(TIMEOUT_SEC)
                    return data
            except socket.timeout:
                break
    print("NO RES")
    sys.exit(1)


def encode_guess(line):
    """Converte uma linha do stdin no campo A1..A8 de uma mensagem TRY.

    Args:
        line: String com os dígitos do palpite (já sem espaços laterais).

    Returns:
        Lista de 8 inteiros: dígitos extraídos de line seguidos de zeros
        até completar 8 posições.
    """
    digits = [int(c) for c in line if c.isdigit()]
    return digits[:8] + [0] * (8 - len(digits))


def decode_pattern(res_fields):
    """Decodifica o campo A1..A8 de uma resposta RES em string exibível.

    Args:
        res_fields: Lista de 8 bytes ASCII vindos de uma mensagem RES.

    Returns:
        String com os caracteres '*', '+' e '-', sem espaços de
        preenchimento das posições além do tamanho da senha.
    """
    return ''.join(chr(b) for b in res_fields).rstrip()


def do_hel(sock, server):
    """Executa a fase de inicialização HEL/RES do protocolo.

    Envia HEL ao servidor e recebe as configurações do jogo. Imprime
    "NA=<n> NT=<n>" na saída padrão.

    Args:
        sock: Socket UDP do cliente.
        server: Tupla (host, porta) do servidor.

    Returns:
        NA: número de dígitos da senha, inferido pela contagem de '?'
        na resposta.

    Raises:
        SystemExit: Se a resposta for inválida ou de tipo inesperado.
    """
    data = send_and_receive(sock, server, build_msg(HEL, 0))
    tipo, seqnum, a_fields, valid = parse_msg(data)
    if not valid or tipo != RES or a_fields is None:
        print("ERRO")
        sys.exit(1)
    nt = seqnum  # SEQNUM da resposta ao HEL carrega NT
    na = sum(1 for b in a_fields if b == ord('?'))  # contagem de '?' = tamanho da senha
    print("NA=%d NT=%d" % (na, nt))
    return na


def do_bye(sock, server, last_seqnum, na):
    """Executa a fase de encerramento BYE/RES do protocolo.

    Envia BYE ao servidor e aguarda a resposta com a senha real.
    Imprime "Senha=<senha>" na saída padrão.

    Args:
        sock: Socket UDP do cliente.
        server: Tupla (host, porta) do servidor.
        last_seqnum: SEQNUM do último TRY enviado, conforme exigido
            pelo protocolo para a mensagem BYE.
        na: Número de dígitos da senha, para extrair os bytes corretos
            do campo A da resposta.

    Raises:
        SystemExit: Se a resposta for inválida ou de tipo inesperado.
    """
    data = send_and_receive(sock, server, build_msg(BYE, last_seqnum))
    tipo, _, res_fields, valid = parse_msg(data)
    if not valid or tipo != RES or res_fields is None:
        print("ERRO")
        sys.exit(1)
    print("Senha=%s" % ''.join(str(b) for b in res_fields[:na]))


def main():
    """Ponto de entrada do cliente.

    Uso: cli.py <host> <porta>

    Lê palpites do stdin linha a linha, enviando cada um ao servidor e
    exibindo a resposta imediatamente. Encerra com BYE ao detectar EOF,
    vitória ou esgotamento das tentativas.
    """
    if len(sys.argv) != 3:
        sys.exit(1)

    server = (sys.argv[1], int(sys.argv[2]))

    # line_buffering=True garante flush após cada '\n'; necessário no Windows
    # onde stdout pode ser bufferizado quando não está ligado a um terminal
    sys.stdout.reconfigure(line_buffering=True)

    sock = make_udp_socket()
    na = do_hel(sock, server)

    last_seqnum = 0
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue

        last_seqnum += 1
        data = send_and_receive(
            sock, server, build_msg(TRY, last_seqnum, encode_guess(line))
        )
        tipo, res_seqnum, res_fields, valid = parse_msg(data)

        if not valid:
            print("ERRO")
            sys.exit(1)

        if tipo == ERR:
            if res_seqnum > 0:
                print("RETRY %d" % res_seqnum)
                last_seqnum -= 1  # tentativa inválida não consome o SEQNUM
            else:
                print("ERRO")
                sys.exit(1)
            continue

        if tipo == RES:
            if res_fields is None:
                print("ERRO")
                sys.exit(1)
            pattern_str = decode_pattern(res_fields)
            print("%d(%d) %s" % (last_seqnum, res_seqnum, pattern_str))
            if pattern_str == '*' * na or res_seqnum == 0:
                break  # senha descoberta ou tentativas esgotadas
        else:
            print("ERRO")
            sys.exit(1)

    do_bye(sock, server, last_seqnum, na)
    sock.close()


if __name__ == '__main__':
    main()
