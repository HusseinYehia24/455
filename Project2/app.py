from flask import Flask, render_template, request, redirect, url_for
from aes import AES, hex_to_bytes, bytes_to_hex, pad_with_count, unpad_with_count

app = Flask(__name__)

MODES = ['ECB', 'CBC', 'CFB', 'OFB', 'CTR']

@app.route('/', methods=['GET'])
def index():
    return render_template('index.html', modes=MODES)

@app.route('/encrypt', methods=['POST'])
def encrypt():
    # operation: encrypt or decrypt
    operation = request.form.get('operation', 'encrypt')
    mode = request.form.get('mode')
    key_hex = request.form.get('key_hex', '')
    key_size = int(request.form.get('key_size', '128'))
    plaintext = request.form.get('plaintext', '')
    cipher_hex = request.form.get('cipher_hex', '')
    iv_hex = request.form.get('iv_hex', '00000000000000000000000000000000')
    counter_hex = request.form.get('counter_hex', '00000000000000000000000000000000')

    key = hex_to_bytes(key_hex)
    iv = hex_to_bytes(iv_hex)
    counter = hex_to_bytes(counter_hex)

    aes = AES(key=key, key_size=key_size)

    trace = {
        'mode': mode,
        'key_size': key_size,
        'round_keys': [[f"{w:08x}" for w in rk] for rk in aes.round_keys],
        'blocks': [],
        'iv': bytes_to_hex(iv),
        'counter': bytes_to_hex(counter)
    }

    prev_cipher = iv
    ctr = int.from_bytes(counter, 'big')

        # Build a structured list of labeled steps for visualization
    # prepare blocks depending on operation
    if operation == 'encrypt':
        data = plaintext.encode('utf-8')
        padded = pad_with_count(data)
        blocks = [padded[i:i+16] for i in range(0, len(padded), 16)]
    else:
        ch = cipher_hex.replace('\n', '').replace('\r', '').replace(' ', '')
        if ch.startswith('0x'):
            ch = ch[2:]
        try:
            cbytes = bytes.fromhex(ch)
        except Exception:
            return "Invalid cipher hex", 400
        if len(cbytes) % 16 != 0:
            return "Ciphertext length must be multiple of 16 bytes", 400
        blocks = [cbytes[i:i+16] for i in range(0, len(cbytes), 16)]

    for i, block in enumerate(blocks):
        def block_to_hex_matrix(b):
            st = [[0]*4 for _ in range(4)]
            for ci in range(4):
                for r in range(4):
                    st[r][ci] = b[ci*4 + r]
            return aes.state_to_hex_matrix(st)

        block_trace = {}
        if operation == 'encrypt':
            block_trace['plain'] = bytes_to_hex(block)
            # ENCRYPT
            if mode == 'ECB':
                states, out = aes.encrypt_block_with_trace(block)
            elif mode == 'CBC':
                xored = bytes(a ^ b for a, b in zip(block, prev_cipher))
                states, out = aes.encrypt_block_with_trace(xored)
                prev_cipher = out
            elif mode == 'CFB':
                states, keystream = aes.encrypt_block_with_trace(prev_cipher)
                out = bytes(a ^ b for a, b in zip(keystream, block))
                prev_cipher = out
            elif mode == 'OFB':
                states, keystream = aes.encrypt_block_with_trace(prev_cipher)
                out = bytes(a ^ b for a, b in zip(keystream, block))
                prev_cipher = keystream
            elif mode == 'CTR':
                counter_block = ctr.to_bytes(16, 'big')
                states, keystream = aes.encrypt_block_with_trace(counter_block)
                out = bytes(a ^ b for a, b in zip(keystream, block))
                ctr += 1
            else:
                return "Unsupported mode", 400

            block_trace['cipher'] = bytes_to_hex(out)
            # Build labeled steps for encryption tracing
            labels = []
            labels.append('Initial AddRoundKey')
            for rn in range(1, aes.n_rounds):
                labels.append(f'Round {rn} — After SubBytes')
                labels.append(f'Round {rn} — After ShiftRows')
                labels.append(f'Round {rn} — After MixColumns')
                labels.append(f'Round {rn} — After AddRoundKey')
            labels.append(f'Round {aes.n_rounds} — After SubBytes')
            labels.append(f'Round {aes.n_rounds} — After ShiftRows')
            labels.append(f'Round {aes.n_rounds} — After AddRoundKey')

            steps = []
            for lbl, st in zip(labels, states):
                steps.append({'label': lbl, 'matrix': aes.state_to_hex_matrix(st)})

            block_trace['steps'] = steps
            trace['blocks'].append(block_trace)

        else:
            # DECRYPT
            block_trace['cipher'] = bytes_to_hex(block)
            if mode == 'ECB':
                states, out = aes.decrypt_block_with_trace(block)
            elif mode == 'CBC':
                states, decrypted = aes.decrypt_block_with_trace(block)
                out = bytes(a ^ b for a, b in zip(decrypted, prev_cipher))
                prev_cipher = block
            elif mode == 'CFB':
                states, keystream = aes.encrypt_block_with_trace(prev_cipher)
                out = bytes(a ^ b for a, b in zip(block, keystream))
                prev_cipher = block
            elif mode == 'OFB':
                states, keystream = aes.encrypt_block_with_trace(prev_cipher)
                out = bytes(a ^ b for a, b in zip(block, keystream))
                prev_cipher = keystream
            elif mode == 'CTR':
                counter_block = ctr.to_bytes(16, 'big')
                states, keystream = aes.encrypt_block_with_trace(counter_block)
                out = bytes(a ^ b for a, b in zip(block, keystream))
                ctr += 1
            else:
                return "Unsupported mode", 400

            block_trace['plain'] = bytes_to_hex(out)
            # Build labeled steps for decryption tracing
            labels = []
            labels.append(f'Initial AddRoundKey (Round {aes.n_rounds})')
            labels.append('After InvShiftRows')
            labels.append('After InvSubBytes')
            for rn in range(aes.n_rounds-1, 0, -1):
                labels.append(f'Round {rn} — After AddRoundKey')
                labels.append(f'Round {rn} — After InvMixColumns')
                labels.append(f'Round {rn} — After InvShiftRows')
                labels.append(f'Round {rn} — After InvSubBytes')
            labels.append('Final AddRoundKey (Round 0)')

            steps = []
            for lbl, st in zip(labels, states):
                steps.append({'label': lbl, 'matrix': aes.state_to_hex_matrix(st)})

            block_trace['steps'] = steps
            trace['blocks'].append(block_trace)

    # If decrypting, attempt to unpad and provide human-readable plaintext
    if operation == 'decrypt':
        all_plain = b''.join(bytes.fromhex(b['plain']) for b in trace['blocks'])
        unp = unpad_with_count(all_plain)
        try:
            trace['decrypted_text'] = unp.decode('utf-8')
        except Exception:
            trace['decrypted_text'] = None

    trace['operation'] = operation
    return render_template('result.html', trace=trace)

if __name__ == '__main__':
    app.run(debug=True)
