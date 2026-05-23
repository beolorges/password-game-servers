# Autor: Leonardo Borges de Oliveira

import random
import select
import socket
import struct
import sys

HEL, TRY, RES, BYE, ERR = 1, 2, 3, 4, 5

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
    # byte mais significativo primeiro); 'h' usa inteiro com sinal porque
    # SEQNUM=-1 é usado na resposta ao BYE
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


def validate_password(pwd_arg):
    """Valida e converte o argumento de senha da linha de comando.

    Uma sequência de zeros (ex: '0000') indica geração aleatória de uma
    senha do comprimento correspondente.

    Args:
        pwd_arg: String com 4 a 8 dígitos decimais sem repetição, ou uma
            sequência de zeros para geração aleatória.

    Returns:
        Lista de inteiros representando a senha, ou None se inválida.
    """
    if not (4 <= len(pwd_arg) <= 8) or not pwd_arg.isdigit():
        return None
    if all(c == '0' for c in pwd_arg):
        return random.sample(range(10), len(pwd_arg))
    password = [int(c) for c in pwd_arg]
    if len(set(password)) != len(password):
        return None
    return password


def is_valid_guess(guess):
    """Verifica se um palpite obedece às regras do jogo.

    Args:
        guess: Lista de inteiros com os dígitos propostos.

    Returns:
        True se todos os dígitos estão entre 0 e 9 e não há repetições.
    """
    return all(0 <= d <= 9 for d in guess) and len(set(guess)) == len(guess)


def new_client_state():
    """Cria o estado inicial para um cliente recém-conectado.

    Returns:
        Dicionário com os campos:
            state: Estado atual da sessão ('WAITING_HEL', 'IN_GAME', 'DONE').
            last_seqnum: Último SEQNUM de TRY aceito; inicia em 0 pois o
                primeiro TRY válido deve ter SEQNUM=1.
            last_response: Cache da última resposta enviada, usado para
                retransmitir sem reprocessar ao receber pacote duplicado.
            hel_response: Resposta ao HEL guardada separadamente de
                last_response, para que uma retransmissão do HEL após
                o início do jogo receba a resposta correta.
    """
    return {
        'state': 'WAITING_HEL',
        'last_seqnum': 0,
        'last_response': None,
        'hel_response': None,
    }


def compute_pattern(guess, password):
    """Calcula o padrão de resposta comparando palpite com a senha.

    Args:
        guess: Lista de inteiros com os dígitos do palpite (tamanho NA).
        password: Lista de inteiros com a senha secreta (tamanho NA).

    Returns:
        Lista de 8 bytes ASCII: '*' (posição e dígito corretos),
        '+' (dígito correto na posição errada), '-' (dígito ausente),
        completada com ' ' até 8 posições.
    """
    na = len(password)
    pattern = []
    for i in range(na):
        if guess[i] == password[i]:
            pattern.append(ord('*'))
        elif guess[i] in password:
            pattern.append(ord('+'))
        else:
            pattern.append(ord('-'))
    pattern += [ord(' ')] * (8 - na)  # campo A1..A8 sempre ocupa 8 bytes
    return pattern


def main():
    """Ponto de entrada do servidor.

    Uso: srv.py <porta> <senha> <NT>

    Aceita datagramas de múltiplos clientes sem threads, usando select()
    para multiplexar o único socket UDP. Encerra após dois clientes
    completarem suas sessões com BYE.
    """
    if len(sys.argv) != 4:
        sys.exit(1)

    port = int(sys.argv[1])
    password = validate_password(sys.argv[2])
    if password is None:
        sys.exit(1)
    nt = int(sys.argv[3])
    na = len(password)

    # SOCK_DGRAM cria um socket UDP — sem conexão estabelecida, sem garantia de entrega;
    # '0.0.0.0' aceita datagramas chegando em qualquer interface de rede da máquina
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('0.0.0.0', port))

    # UDP não tem conexão, então cada cliente é identificado pelo endereço de origem
    clients = {}
    clients_done = 0

    def send_reply(addr, msg):
        """Envia uma resposta e a armazena em cache para retransmissão."""
        clients[addr]['last_response'] = msg
        sock.sendto(msg, addr)

    def send_err(addr, seqnum):
        """Envia mensagem de erro ao cliente.

        Args:
            addr: Endereço UDP do cliente.
            seqnum: 0 para erro de protocolo; >0 para palpite inválido
                (cliente pode tentar novamente sem consumir tentativa).
        """
        sock.sendto(build_msg(ERR, seqnum), addr)

    def handle_hel(addr, seqnum):
        """Processa mensagem HEL e inicia a sessão do cliente."""
        if seqnum != 0:
            send_err(addr, 0)
            return
        clients[addr]['state'] = 'IN_GAME'
        clients[addr]['last_seqnum'] = 0
        # SEQNUM=NT informa o total de tentativas; NA '?' indicam o tamanho da senha
        pattern = [ord('?')] * na + [ord(' ')] * (8 - na)
        msg = build_msg(RES, nt, pattern)
        clients[addr]['hel_response'] = msg
        send_reply(addr, msg)

    def handle_try(addr, seqnum, a_fields):
        """Processa um palpite TRY e responde com o padrão ou erro."""
        client = clients[addr]

        if seqnum == client['last_seqnum']:
            # Duplicata: o cliente retransmitiu porque não recebeu nossa resposta anterior
            if client['last_response']:
                sock.sendto(client['last_response'], addr)
            return

        if seqnum != client['last_seqnum'] + 1:
            send_err(addr, 0)
            return

        if a_fields is None:
            send_err(addr, 0)
            return

        guess = a_fields[:na]

        if not is_valid_guess(guess):
            # last_seqnum não avança: tentativa inválida não é contabilizada
            msg = build_msg(ERR, seqnum)
            clients[addr]['last_response'] = msg
            sock.sendto(msg, addr)
            return

        client['last_seqnum'] = seqnum
        remaining = nt - seqnum  # SEQNUM da RES = tentativas restantes
        send_reply(addr, build_msg(RES, remaining, compute_pattern(guess, password)))

    def handle_bye(addr):
        """Encerra a sessão do cliente e envia a senha real."""
        nonlocal clients_done
        pwd_bytes = list(password) + [0] * (8 - na)
        send_reply(addr, build_msg(RES, -1, pwd_bytes))  # SEQNUM=-1 sinaliza resposta final
        clients[addr]['state'] = 'DONE'
        clients_done += 1

    def handle_message(data, addr):
        """Despacha um datagrama recebido para o handler correto."""
        tipo, seqnum, a_fields, valid = parse_msg(data)

        if not valid or tipo is None:
            send_err(addr, 0)
            return

        if addr not in clients:
            clients[addr] = new_client_state()

        client = clients[addr]
        state = client['state']

        if state == 'DONE':
            # Retransmissão do BYE: o cliente não recebeu nossa resposta final
            if client['last_response']:
                sock.sendto(client['last_response'], addr)
            return

        if state == 'WAITING_HEL':
            if tipo == HEL:
                handle_hel(addr, seqnum)
            else:
                send_err(addr, 0)

        elif state == 'IN_GAME':
            if tipo == TRY:
                handle_try(addr, seqnum, a_fields)
            elif tipo == BYE:
                handle_bye(addr)
            elif tipo == HEL and seqnum == 0:
                # Retransmissão do HEL: o cliente não recebeu nossa resposta inicial
                if client['hel_response']:
                    sock.sendto(client['hel_response'], addr)
            else:
                send_err(addr, 0)

    # select() aguarda um datagrama chegar sem ocupar CPU nem precisar de threads
    while clients_done < 2:
        readable, _, _ = select.select([sock], [], [])
        if sock in readable:
            data, addr = sock.recvfrom(UDP_BUFSIZE)
            handle_message(data, addr)

    sock.close()


if __name__ == '__main__':
    main()
