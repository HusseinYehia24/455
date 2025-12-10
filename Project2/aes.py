# AES implementation with trace support for educational visualization
# Includes S-box, inverse S-box, and Rcon tables and helper functions

s_box = [
    # 16x16 table flattened into rows of 16 values
    [0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76],
    [0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0],
    [0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15],
    [0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75],
    [0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84],
    [0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf],
    [0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8],
    [0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2],
    [0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73],
    [0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb],
    [0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79],
    [0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08],
    [0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a],
    [0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e],
    [0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf],
    [0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16]
]

inv_s_box = [
    [0x52,0x09,0x6A,0xD5,0x30,0x36,0xA5,0x38,0xBF,0x40,0xA3,0x9E,0x81,0xF3,0xD7,0xFB],
    [0x7C,0xE3,0x39,0x82,0x9B,0x2F,0xFF,0x87,0x34,0x8E,0x43,0x44,0xC4,0xDE,0xE9,0xCB],
    [0x54,0x7B,0x94,0x32,0xA6,0xC2,0x23,0x3D,0xEE,0x4C,0x95,0x0B,0x42,0xFA,0xC3,0x4E],
    [0x08,0x2E,0xA1,0x66,0x28,0xD9,0x24,0xB2,0x76,0x5B,0xA2,0x49,0x6D,0x8B,0xD1,0x25],
    [0x72,0xF8,0xF6,0x64,0x86,0x68,0x98,0x16,0xD4,0xA4,0x5C,0xCC,0x5D,0x65,0xB6,0x92],
    [0x6C,0x70,0x48,0x50,0xFD,0xED,0xB9,0xDA,0x5E,0x15,0x46,0x57,0xA7,0x8D,0x9D,0x84],
    [0x90,0xD8,0xAB,0x00,0x8C,0xBC,0xD3,0x0A,0xF7,0xE4,0x58,0x05,0xB8,0xB3,0x45,0x06],
    [0xD0,0x2C,0x1E,0x8F,0xCA,0x3F,0x0F,0x02,0xC1,0xAF,0xBD,0x03,0x01,0x13,0x8A,0x6B],
    [0x3A,0x91,0x11,0x41,0x4F,0x67,0xDC,0xEA,0x97,0xF2,0xCF,0xCE,0xF0,0xB4,0xE6,0x73],
    [0x96,0xAC,0x74,0x22,0xE7,0xAD,0x35,0x85,0xE2,0xF9,0x37,0xE8,0x1C,0x75,0xDF,0x6E],
    [0x47,0xF1,0x1A,0x71,0x1D,0x29,0xC5,0x89,0x6F,0xB7,0x62,0x0E,0xAA,0x18,0xBE,0x1B],
    [0xFC,0x56,0x3E,0x4B,0xC6,0xD2,0x79,0x20,0x9A,0xDB,0xC0,0xFE,0x78,0xCD,0x5A,0xF4],
    [0x1F,0xDD,0xA8,0x33,0x88,0x07,0xC7,0x31,0xB1,0x12,0x10,0x59,0x27,0x80,0xEC,0x5F],
    [0x60,0x51,0x7F,0xA9,0x19,0xB5,0x4A,0x0D,0x2D,0xE5,0x7A,0x9F,0x93,0xC9,0x9C,0xEF],
    [0xA0,0xE0,0x3B,0x4D,0xAE,0x2A,0xF5,0xB0,0xC8,0xEB,0xBB,0x3C,0x83,0x53,0x99,0x61],
    [0x17,0x2B,0x04,0x7E,0xBA,0x77,0xD6,0x26,0xE1,0x69,0x14,0x63,0x55,0x21,0x0C,0x7D]
]

# Rcon: round constants (first element is unused to make indexing match standard AES, rcon[1] = 0x01)
rcon = [0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36,0x6C,0xD8,0xAB,0x4D,0x9A]

class AES:
    def __init__(self, key=None, key_size=128):
        self.key_size = key_size
        self.key = None
        self.round_keys = None
        self.n_rounds = 10 if key_size == 128 else 12 if key_size == 192 else 14

        if key is not None:
            self.set_key(key, key_size)

    def set_key(self, key, key_size=None):
        if key_size is not None:
            self.key_size = key_size
            if key_size == 128:
                self.n_rounds = 10
            elif key_size == 192:
                self.n_rounds = 12
            elif key_size == 256:
                self.n_rounds = 14
            else:
                raise ValueError("Key size must be 128, 192, or 256 bits")
        self.key = self._format_key(key, self.key_size // 8)
        self.round_keys = self.key_expansion(self.key)

    def _format_key(self, key, key_bytes):
        if len(key) < key_bytes:
            return key + b'\x00' * (key_bytes - len(key))
        elif len(key) > key_bytes:
            return key[:key_bytes]
        return key

    def key_expansion(self, key):
        key_bits = self.key_size
        words_in_key = key_bits // 32     # 4, 6, or 8
        total_rounds = self.n_rounds      # Use self.n_rounds instead of calculating
        
        total_words = 4 * (total_rounds + 1)
        all_words = [0] * total_words
        
        # Copying the original key into the first words_in_key words
        for i in range(words_in_key):
            word = (key[4*i] << 24) | (key[4*i+1] << 16) | (key[4*i+2] << 8) | key[4*i+3]
            all_words[i] = word
        
        # Generating the remaining words
        for i in range(words_in_key, total_words):
            prev_word = all_words[i-1]

            if i % words_in_key == 0:
                temp = self._apply_G(prev_word, i//words_in_key)
            elif words_in_key > 6 and i % words_in_key == 4:
                byte1 = (prev_word >> 24) & 0xFF
                byte2 = (prev_word >> 16) & 0xFF
                byte3 = (prev_word >> 8) & 0xFF
                byte4 = prev_word & 0xFF
                sub_byte1 = s_box[byte1 >> 4][byte1 & 0x0F]
                sub_byte2 = s_box[byte2 >> 4][byte2 & 0x0F]
                sub_byte3 = s_box[byte3 >> 4][byte3 & 0x0F]
                sub_byte4 = s_box[byte4 >> 4][byte4 & 0x0F]
                temp = (sub_byte1 << 24) | (sub_byte2 << 16) | (sub_byte3 << 8) | sub_byte4
            else:
                temp = prev_word
            
            all_words[i] = all_words[i - words_in_key] ^ temp

        # Group every 4 words into a round key
        round_keys = []
        for i in range(0, total_words, 4):
            round_key = all_words[i:i+4]
            round_keys.append(round_key)
        return round_keys

    def key_expansion_with_trace(self, key):
        """Generate round keys with detailed computation steps for each round"""
        key_bits = self.key_size
        words_in_key = key_bits // 32
        total_rounds = self.n_rounds
        total_words = 4 * (total_rounds + 1)
        all_words = [0] * total_words
        traces = []  # Store computation details for each round
        
        # Initial key words
        for i in range(words_in_key):
            word = (key[4*i] << 24) | (key[4*i+1] << 16) | (key[4*i+2] << 8) | key[4*i+3]
            all_words[i] = word
        
        # Generate remaining words with traces
        for i in range(words_in_key, total_words):
            prev_word = all_words[i-1]
            round_idx = i // 4
            trace = None
            
            if i % words_in_key == 0:
                # Apply G function (RotWord + SubWord + Rcon)
                round_num = i // words_in_key
                
                # Step 1: RotWord
                rotated = ((prev_word << 8) & 0xFFFFFFFF) | (prev_word >> 24)
                
                # Step 2: SubWord
                byte1 = (rotated >> 24) & 0xFF
                byte2 = (rotated >> 16) & 0xFF
                byte3 = (rotated >> 8) & 0xFF
                byte4 = rotated & 0xFF
                sub_byte1 = s_box[byte1 >> 4][byte1 & 0x0F]
                sub_byte2 = s_box[byte2 >> 4][byte2 & 0x0F]
                sub_byte3 = s_box[byte3 >> 4][byte3 & 0x0F]
                sub_byte4 = s_box[byte4 >> 4][byte4 & 0x0F]
                sub_word = (sub_byte1 << 24) | (sub_byte2 << 16) | (sub_byte3 << 8) | sub_byte4
                
                # Step 3: XOR with Rcon
                round_constant = rcon[round_num] << 24
                temp = sub_word ^ round_constant
                
                # Calculate result
                result = all_words[i - words_in_key] ^ temp
                
                # Store trace with G function
                trace = {
                    'round': round_idx,
                    'word_index': i,
                    'type': 'g_function',
                    'prev_word': f'{prev_word:08x}',
                    'rotated': f'{rotated:08x}',
                    'subbed': f'{sub_word:08x}',
                    'rcon': f'{round_constant:08x}',
                    'after_rcon': f'{temp:08x}',
                    'xor_with': f'{all_words[i - words_in_key]:08x}',
                    'xor_with_index': i - words_in_key,
                    'result': f'{result:08x}'
                }
                    
            elif words_in_key > 6 and i % words_in_key == 4:
                # SubWord only (for 256-bit keys)
                byte1 = (prev_word >> 24) & 0xFF
                byte2 = (prev_word >> 16) & 0xFF
                byte3 = (prev_word >> 8) & 0xFF
                byte4 = prev_word & 0xFF
                sub_byte1 = s_box[byte1 >> 4][byte1 & 0x0F]
                sub_byte2 = s_box[byte2 >> 4][byte2 & 0x0F]
                sub_byte3 = s_box[byte3 >> 4][byte3 & 0x0F]
                sub_byte4 = s_box[byte4 >> 4][byte4 & 0x0F]
                temp = (sub_byte1 << 24) | (sub_byte2 << 16) | (sub_byte3 << 8) | sub_byte4
                
                result = all_words[i - words_in_key] ^ temp
                
                trace = {
                    'round': round_idx,
                    'word_index': i,
                    'type': 'subword',
                    'prev_word': f'{prev_word:08x}',
                    'subbed': f'{temp:08x}',
                    'xor_with': f'{all_words[i - words_in_key]:08x}',
                    'xor_with_index': i - words_in_key,
                    'result': f'{result:08x}'
                }
            else:
                # Simple XOR
                temp = prev_word
                result = all_words[i - words_in_key] ^ temp
                
                trace = {
                    'round': round_idx,
                    'word_index': i,
                    'type': 'xor',
                    'prev_word': f'{prev_word:08x}',
                    'xor_with': f'{all_words[i - words_in_key]:08x}',
                    'xor_with_index': i - words_in_key,
                    'result': f'{result:08x}'
                }
            
            all_words[i] = all_words[i - words_in_key] ^ temp
            
            # Add trace to appropriate round
            if trace:
                if round_idx < len(traces):
                    traces[round_idx].append(trace)
                else:
                    while len(traces) < round_idx:
                        traces.append([])
                    traces.append([trace])
        
        # Group into round keys
        round_keys = []
        for i in range(0, total_words, 4):
            round_key = all_words[i:i+4]
            round_keys.append(round_key)
        
        return round_keys, traces

    def _apply_G(self, word, round_num):
        # Rotate left by one byte
        temp = ((word << 8) & 0xFFFFFFFF) | (word >> 24)

        # Substitute each byte using S-box
        byte1 = (temp >> 24) & 0xFF
        byte2 = (temp >> 16) & 0xFF
        byte3 = (temp >> 8) & 0xFF
        byte4 = temp & 0xFF
        sub_byte1 = s_box[byte1 >> 4][byte1 & 0x0F]
        sub_byte2 = s_box[byte2 >> 4][byte2 & 0x0F]
        sub_byte3 = s_box[byte3 >> 4][byte3 & 0x0F]
        sub_byte4 = s_box[byte4 >> 4][byte4 & 0x0F]
        sub_word = (sub_byte1 << 24) | (sub_byte2 << 16) | (sub_byte3 << 8) | sub_byte4
        
        # XOR with round constant
        round_constant = rcon[round_num] << 24
        g_word = sub_word ^ round_constant
        return g_word

    # Encryption

    def encrypt_block(self, block):
        if len(block) != 16:
            raise ValueError("Block must be 16 bytes")
        
        # Convert 16-byte block to 4x4 state matrix
        state = [[0]*4 for _ in range(4)]
        for i in range(4):
            for j in range(4):
                state[j][i] = block[i*4 + j]
        
        round_keys = self.round_keys
        
        # Initial round: AddRoundKey only
        self._add_round_key(state, round_keys, 0)
        
        for round_num in range(1, self.n_rounds):
            self._sub_bytes(state)
            self._shift_rows(state)
            self._mix_columns(state)
            self._add_round_key(state, round_keys, round_num)
        
        self._sub_bytes(state)
        self._shift_rows(state)
        self._add_round_key(state, round_keys, self.n_rounds)
        
        # Convert state matrix back to 16-byte array
        output = bytearray(16)
        for i in range(4):
            for j in range(4):
                output[i*4 + j] = state[j][i]
        
        return bytes(output)
    
    def _sub_bytes(self, state):
        for i in range(4):
            for j in range(4):
                byte = state[i][j]
                row = (byte >> 4) & 0x0F
                col = byte & 0x0F
                state[i][j] = s_box[row][col]

    def _shift_rows(self, state):
        state[1] = state[1][1:] + state[1][:1]
        state[2] = state[2][2:] + state[2][:2]
        state[3] = state[3][3:] + state[3][:3]
    
    def _mix_columns(self, state):
        for i in range(4):
            s0 = state[0][i]
            s1 = state[1][i]
            s2 = state[2][i]
            s3 = state[3][i]
            
            # Matrix multiplication in GF(2^8)
            state[0][i] = self._gmul(0x02, s0) ^ self._gmul(0x03, s1) ^ s2 ^ s3
            state[1][i] = s0 ^ self._gmul(0x02, s1) ^ self._gmul(0x03, s2) ^ s3
            state[2][i] = s0 ^ s1 ^ self._gmul(0x02, s2) ^ self._gmul(0x03, s3)
            state[3][i] = self._gmul(0x03, s0) ^ s1 ^ s2 ^ self._gmul(0x02, s3)

    # Decryption
    
    def decrypt_block(self, block):
        if len(block) != 16:
            raise ValueError("Block must be 16 bytes")
        
        # Convert 16-byte block to 4x4 state matrix
        state = [[0]*4 for _ in range(4)]
        for i in range(4):
            for j in range(4):
                state[j][i] = block[i*4 + j]

        # Use precomputed round keys
        round_keys = self.round_keys
        
        # Initial decryption round
        self._add_round_key(state, round_keys, self.n_rounds)
        self._inv_shift_rows(state)
        self._inv_sub_bytes(state)
        
        # Main decryption rounds
        for round_num in range(self.n_rounds-1, 0, -1):
            self._add_round_key(state, round_keys, round_num)
            self._inv_mix_columns(state)
            self._inv_shift_rows(state)
            self._inv_sub_bytes(state)
        
        # Final round
        self._add_round_key(state, round_keys, 0)
        
        output = bytearray(16)
        for i in range(4):
            for j in range(4):
                output[i*4 + j] = state[j][i]
        
        return bytes(output)
    
    def _inv_sub_bytes(self, state):
        for i in range(4):
            for j in range(4):
                byte = state[i][j]
                row = (byte >> 4) & 0x0F
                col = byte & 0x0F
                state[i][j] = inv_s_box[row][col]
    
    def _inv_shift_rows(self, state):
        state[1] = state[1][-1:] + state[1][:-1]
        state[2] = state[2][-2:] + state[2][:-2]
        state[3] = state[3][-3:] + state[3][:-3]
    
    def _inv_mix_columns(self, state):
        for i in range(4):
            s0 = state[0][i]
            s1 = state[1][i]
            s2 = state[2][i]
            s3 = state[3][i]
            
            # Inverse matrix multiplication in GF(2^8)
            state[0][i] = (self._gmul(0x0e, s0) ^ self._gmul(0x0b, s1) ^ 
                          self._gmul(0x0d, s2) ^ self._gmul(0x09, s3))
            state[1][i] = (self._gmul(0x09, s0) ^ self._gmul(0x0e, s1) ^ 
                          self._gmul(0x0b, s2) ^ self._gmul(0x0d, s3))
            state[2][i] = (self._gmul(0x0d, s0) ^ self._gmul(0x09, s1) ^ 
                          self._gmul(0x0e, s2) ^ self._gmul(0x0b, s3))
            state[3][i] = (self._gmul(0x0b, s0) ^ self._gmul(0x0d, s1) ^ 
                          self._gmul(0x09, s2) ^ self._gmul(0x0e, s3))
    
    # Supporting Functions

    def _gmul(self, a, b):
        """
        Galois Field multiplication in GF(2^8)
        """
        p = 0
        for _ in range(8):
            if b & 1:
                p ^= a
            hi_bit_set = a & 0x80
            a <<= 1
            if hi_bit_set:
                a ^= 0x1b  # x^8 + x^4 + x^3 + x + 1
            b >>= 1
        return p & 0xFF
    
    def _add_round_key(self, state, round_keys, round_num):
        round_key = round_keys[round_num]
        for i in range(4):
            word = round_key[i]
            for j in range(4):
                state[j][i] ^= (word >> (8 * (3 - j))) & 0xFF

    # ----- Additional helper methods for tracing and visualization -----
    def encrypt_block_with_trace(self, block):
        """Return a list of state matrices after each major step and the final ciphertext block.
        The list includes: initial state after AddRoundKey, then for each round a snapshot after SubBytes, ShiftRows, MixColumns (if applicable), and AddRoundKey. The final element is the output bytes."""
        if len(block) != 16:
            raise ValueError("Block must be 16 bytes")

        # Convert to state
        state = [[0]*4 for _ in range(4)]
        for i in range(4):
            for j in range(4):
                state[j][i] = block[i*4 + j]

        states = []
        # Initial AddRoundKey
        self._add_round_key(state, self.round_keys, 0)
        states.append(self._copy_state(state))

        for round_num in range(1, self.n_rounds):
            self._sub_bytes(state)
            states.append(self._copy_state(state))
            self._shift_rows(state)
            states.append(self._copy_state(state))
            self._mix_columns(state)
            states.append(self._copy_state(state))
            self._add_round_key(state, self.round_keys, round_num)
            states.append(self._copy_state(state))

        # Final round
        self._sub_bytes(state)
        states.append(self._copy_state(state))
        self._shift_rows(state)
        states.append(self._copy_state(state))
        self._add_round_key(state, self.round_keys, self.n_rounds)
        states.append(self._copy_state(state))

        # Convert state to bytes
        output = bytearray(16)
        for i in range(4):
            for j in range(4):
                output[i*4 + j] = state[j][i]

        # Return states and final ciphertext as bytes
        return states, bytes(output)

    def decrypt_block_with_trace(self, block):
        """Return a list of state matrices tracing the decryption steps and the final plaintext bytes.
        Snapshots are captured after each major inverse step to mirror encrypt_block_with_trace order.
        """
        if len(block) != 16:
            raise ValueError("Block must be 16 bytes")

        state = [[0]*4 for _ in range(4)]
        for i in range(4):
            for j in range(4):
                state[j][i] = block[i*4 + j]

        states = []

        # Initial AddRoundKey (round n)
        self._add_round_key(state, self.round_keys, self.n_rounds)
        states.append(self._copy_state(state))

        # First inverse sub/shift
        self._inv_shift_rows(state)
        states.append(self._copy_state(state))
        self._inv_sub_bytes(state)
        states.append(self._copy_state(state))

        # Main rounds
        for round_num in range(self.n_rounds-1, 0, -1):
            self._add_round_key(state, self.round_keys, round_num)
            states.append(self._copy_state(state))
            self._inv_mix_columns(state)
            states.append(self._copy_state(state))
            self._inv_shift_rows(state)
            states.append(self._copy_state(state))
            self._inv_sub_bytes(state)
            states.append(self._copy_state(state))

        # Final AddRoundKey(0)
        self._add_round_key(state, self.round_keys, 0)
        states.append(self._copy_state(state))

        # Convert to bytes
        output = bytearray(16)
        for i in range(4):
            for j in range(4):
                output[i*4 + j] = state[j][i]

        return states, bytes(output)

    def _copy_state(self, state):
        return [[state[r][c] for c in range(4)] for r in range(4)]

    def state_to_hex_matrix(self, state):
        """Return a 4x4 matrix of hex strings for display"""
        return [[f"{b:02x}" for b in row] for row in state]

# Utility helpers for the web app

def hex_to_bytes(h):
    h = h.strip()
    if h.startswith('0x'):
        h = h[2:]
    if len(h) % 2 == 1:
        h = '0' + h
    try:
        return bytes.fromhex(h)
    except Exception:
        return b'\x00'*16


def bytes_to_hex(b):
    return b.hex()


def pad_with_count(data: bytes) -> bytes:
    # Project-specific padding:
    # - Fill the remainder of the final 16-byte block with zero bytes
    # - Use the final byte of the last block to store the pad length (1..16)
    # This ensures the total length is a multiple of 16 and the last byte
    # indicates how many padding bytes were added (including that length byte).
    r = len(data) % 16
    pad_len = 16 - r if r != 0 else 16
    # number of zero bytes before the length byte
    zero_count = pad_len - 1
    return data + (b'\x00' * zero_count) + bytes([pad_len])


def unpad_with_count(data: bytes) -> bytes:
    """Remove project-specific padding. If padding invalid, return data unchanged.
    Padding convention: last byte = pad_len (1..16), preceding (pad_len-1) bytes are zeros.
    """
    if not data:
        return data
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16:
        return data
    if len(data) < pad_len:
        return data
    zero_count = pad_len - 1
    if data[-pad_len:-1] != b'\x00' * zero_count:
        return data
    return data[:-pad_len]
