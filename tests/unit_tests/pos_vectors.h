// Known answers for the proof of stake unit tests. Made by a script that runs the text of the
// functions compute_shuffled_permutation and get_beacon_proposer_indices of ethereum/consensus-specs
// v1.7.2 with the constants of pos::test_config(). Not edited by hand.

struct pos_shuffle_vector { uint64_t count; const char *seed; const char *permutation_sha256; std::vector<uint64_t> first; };
static const pos_shuffle_vector pos_shuffle_vectors[] = {
  { 1, "\x86\xa2\xf7\xd1\x61\xd7\xfd\xb6\xff\xdd\xce\xbf\x04\xa8\xa2\xbf\xd7\xe8\xae\xc8\xa7\x0c\x2d\x2b\xe5\xc7\x90\x5b\xed\x97\x1c\xd9", "\xaf\x55\x70\xf5\xa1\x81\x0b\x7a\xf7\x8c\xaf\x4b\xc7\x0a\x66\x0f\x0d\xf5\x1e\x42\xba\xf9\x1d\x4d\xe5\xb2\x32\x8d\xe0\xe8\x3d\xfc", { 0 } },
  { 2, "\xf6\x21\x3c\x33\x2a\x63\x78\x60\x53\xe2\xb0\x03\xfc\xf6\xdf\x3a\x65\x79\xa5\xae\xbd\xeb\x19\x1e\x69\x5c\xc0\x32\x5d\xfe\xf8\x5c", "\x9d\x34\x14\x9f\xbd\x1f\xe7\x77\xeb\x23\x87\x99\x05\x4c\x8c\xbf\xbc\xe3\x72\x25\x5f\x21\x9f\x87\x40\x83\x8d\xef\x9b\xfd\x02\xdb", { 0, 1 } },
  { 3, "\xb6\x1a\x66\xf3\xbd\xad\x71\xf4\xc6\x4f\x2e\xde\x96\xff\x94\x1a\xf4\x74\x50\xc9\x48\xa6\x97\x75\xac\xcd\x1a\xc8\x42\x0d\x3e\x65", "\xe9\x2b\x80\xd2\xee\x5a\xb0\xf6\x3d\x28\x67\x28\xdc\x98\x49\x45\x0b\x7c\xf4\x39\xc2\xc2\x71\x8d\x3b\xac\x63\x2a\x51\x0f\xd5\x0c", { 1, 2, 0 } },
  { 7, "\xac\xf1\xa1\x80\x31\x59\xae\x32\xcc\x17\x1c\x60\xa9\x1a\x32\x9c\x67\xd6\x27\xba\x10\x0f\x1f\xe6\xee\x9d\xb3\x1b\x37\xc0\x03\xbd", "\xbe\x84\x5e\xcf\x5b\x2d\x30\xad\x6b\x4c\xa4\xd8\xc7\xd4\x36\xdf\x99\xeb\xe0\x68\xc3\x55\xb5\x90\xcb\x32\x69\xde\x32\xfe\x5a\xcf", { 1, 6, 3, 0, 2, 5, 4 } },
  { 10, "\xc2\xfe\xa8\xc8\x98\x2a\x49\x35\x54\x38\x07\x67\x10\xe9\x55\x2c\x8b\x33\x20\x15\xa4\x93\xa3\x5a\x90\xfa\xfe\x7b\x6e\xd9\x62\x93", "\x3f\xa6\x08\xa0\x47\xb5\x10\x1a\x57\x1b\x1c\x88\xdd\x33\x7d\x54\x29\xc8\xdf\x66\x5c\x4d\x00\xd8\x9d\x95\xc0\x20\x61\x8a\x50\x20", { 1, 0, 3, 2, 6, 8, 4, 9, 5, 7 } },
  { 33, "\x96\xfd\x8d\x6b\x86\xda\xc9\x9b\x52\xcd\x77\x69\x6a\xf4\x03\x61\x07\x19\x88\x49\xcb\x75\x10\xef\x08\x91\xb7\x4d\xe8\x99\x03\xc8", "\xe8\xce\xa7\x82\xa4\x59\xd6\x5e\x13\x21\x91\x72\x7f\x8b\xc5\x75\x07\x2f\xfc\xcc\xa5\x3d\xa9\xe6\x9d\xf5\x8d\x47\x17\x48\xce\x1d", { 10, 13, 14, 18, 30, 4, 32, 21, 12, 20, 8, 0, 19, 5, 27, 15 } },
  { 100, "\x90\xdc\x4e\x4e\xd4\x04\xe1\xdd\x86\x99\x69\x4d\x88\xcd\xaf\x72\x6c\xb1\x8b\x55\x7d\x67\xec\x8b\x77\x4b\xc8\x9f\x07\xe2\x83\x0d", "\x8c\x03\x42\xb0\xe2\xdc\xd1\xfc\x66\x99\x6b\xd0\x42\x15\x8a\xf0\x92\xca\xfb\xee\xc0\xaf\x55\x78\x03\xc4\xaf\x6e\xb3\xaf\x45\xe4", { 82, 33, 48, 37, 58, 81, 67, 52, 63, 46, 85, 34, 14, 57, 5, 40 } },
  { 255, "\x50\xec\x09\x85\x20\xdd\x42\x80\xc6\x8c\x19\xfe\x0e\xa3\x36\x21\x16\xc4\xe1\x10\x70\xeb\x37\x65\x27\x54\xe9\x02\x6d\x92\x2a\x22", "\xff\x20\xb5\xb2\xa9\xb0\xe3\x51\xbe\x4f\x80\x6a\x3a\xb1\x54\xa2\xf0\x44\xc1\xd3\x62\x44\x8b\x6c\x48\x34\x77\xae\xba\x62\x8a\xf6", { 94, 67, 166, 49, 7, 223, 117, 105, 132, 88, 209, 170, 201, 220, 106, 241 } },
  { 256, "\x5e\x57\x14\x07\x0c\xda\x43\x77\xf2\xa0\x0b\x06\x5f\x83\x33\x62\x6f\x4d\x13\x06\x06\x32\x11\xe7\x19\x4c\x68\xf7\xf6\x8e\x43\xaa", "\x0d\x5f\xca\x0b\xb8\xb4\x54\x41\xc3\x45\xe5\xe9\x55\xab\x37\x8b\x1d\xc5\x15\x63\x8a\x16\x57\x69\xb9\xac\x14\x83\x8f\x1b\x82\xd9", { 66, 21, 25, 128, 26, 102, 65, 90, 37, 124, 131, 77, 199, 20, 219, 251 } },
  { 257, "\x7b\xf9\xd9\x0c\x79\x76\x1b\x73\xb2\xf8\x5a\xab\x05\xc3\x5d\xe0\xae\x9c\xdb\xa2\xe5\x49\xd1\xf0\x47\x6c\x1d\x01\xee\xc4\x0f\x2b", "\x90\x3e\xf9\xf7\x96\x06\xd4\xb3\xd6\x63\x46\x1c\x6c\x9b\x07\x53\x62\x90\x7c\x7a\x42\x92\x1f\x99\x63\x40\xbd\xcb\x28\xa2\x32\x63", { 174, 251, 229, 200, 146, 230, 218, 108, 222, 49, 9, 167, 17, 227, 112, 13 } },
  { 1000, "\xbf\x46\xcf\x97\x11\x4d\x87\x27\x0d\x73\x37\xb7\x44\xa0\xc9\xb4\x9e\x85\x63\x0c\x76\x08\x5a\xfc\x8e\x53\x15\x20\xc9\xaa\x0c\xc5", "\xfe\xae\x9f\x54\xab\x5e\xa3\xa8\xe2\x53\xf0\x68\x10\x7e\x1a\xc5\x9e\x02\xb0\x04\x44\x25\x43\x42\xd9\x15\x76\x93\x57\x9c\xf3\x5b", { 6, 626, 245, 895, 41, 165, 847, 885, 961, 522, 603, 635, 679, 838, 438, 387 } },
  { 4099, "\xd3\xc6\xb4\x34\x17\x37\x15\x07\xe9\x96\x94\x14\x5b\x48\xc5\x95\x45\x51\x4c\x7e\xa6\x33\xc3\x11\x5c\x42\xce\xaf\xaa\x7a\xc0\x02", "\x84\x45\x17\xd3\x04\x15\x79\xca\x8a\x6e\x1a\xeb\x2f\x8f\x8d\x90\xcd\xb8\x1e\x85\x4b\x4b\xbc\x99\x12\x54\x87\xb8\x8d\x2f\x89\xed", { 2767, 1854, 1703, 1587, 500, 814, 2126, 1595, 2548, 139, 2334, 2269, 3912, 1389, 1623, 1164 } },
};

struct pos_proposer_vector { uint64_t epoch; const char *mix; std::vector<uint64_t> effective_increments; std::vector<uint64_t> activation_epochs; std::vector<uint64_t> exit_epochs; std::vector<uint64_t> proposers; };
static const pos_proposer_vector pos_proposer_vectors[] = {
  { 3, "\x85\x8a\x9c\x42\x90\x90\x91\x42\x9e\x76\x81\xf8\xa3\x8a\x7a\xa6\xa0\x06\x86\x3e\x11\xcf\x41\xe2\x01\x76\x17\xc7\xfd\x58\x73\x61", { 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32 }, { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, { UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX }, { 7, 10, 8, 6, 10, 10, 15, 6 } },
  { 5, "\x4a\xd3\x37\x40\xc4\x92\x55\x3e\x05\x9c\x37\x93\xc2\x55\xee\x90\x1f\xb3\x39\x2c\xe5\xd5\x5f\x95\x99\xa9\xd3\xc5\xe3\xe4\x52\x68", { 32, 64, 2048, 1, 500, 32, 32, 1024, 16, 31, 33, 2047, 100, 32, 32, 700, 32, 8, 32, 32, 2048, 32, 96, 32 }, { 0, 0, 0, 9, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, { UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, 5, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, 4, 6, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX }, { 20, 2, 15, 2, 22, 20, 20, 6 } },
  { 40, "\x5d\x56\x06\x6c\x4e\x94\xf2\xc9\xb4\x6f\xaa\x4d\xd4\x87\x20\xf7\x22\x1c\xa1\x02\x6f\x2c\xa3\x42\x15\xa6\x10\x4d\x9b\x67\x00\xa9", { 1, 38, 75, 112, 149, 186, 223, 260, 297, 334, 371, 408, 445, 482, 519, 556, 593, 630, 667, 704, 741, 778, 815, 852, 889, 926, 963, 1000, 1037, 1074, 1111, 1148, 1185, 1222, 1259, 1296, 1333, 1370, 1407, 1444, 1481, 1518, 1555, 1592, 1629, 1666, 1703, 1740, 1777, 1814, 1851, 1888, 1925, 1962, 1999, 2036, 25, 62, 99, 136, 173 }, { 0, 10, 20, 30, 40, 50, 60, 0, 10, 20, 30, 40, 50, 60, 0, 10, 20, 30, 40, 50, 60, 0, 10, 20, 30, 40, 50, 60, 0, 10, 20, 30, 40, 50, 60, 0, 10, 20, 30, 40, 50, 60, 0, 10, 20, 30, 40, 50, 60, 0, 10, 20, 30, 40, 50, 60, 0, 10, 20, 30, 40 }, { 41, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, 43, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, 42, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, 41, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, 43, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, 42, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, 41, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, 43, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, 42, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, 41, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, 43, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, 42, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, 41 }, { 32, 39, 37, 49, 21, 24, 46, 35 } },
};

// Test case 1 of RFC 9858 (appendix A: LMS_SHA256_M24_H5 with LMOTS_SHA256_N24_W8), as hexadecimal digits. The
// standard's texts are those of a tree of trees with one level: here without the number of levels in front of the
// key and the signature. The message is "Test mesage for SHA256/192" (the standard spells it so) and the end of a line.
static const char pos_lms_message[] = "54657374206d657361676520666f72205348413235362f3139320a";
static const char pos_lms_public_key[] = "0000000a00000008202122232425262728292a2b2c2d2e2f2c571450aed99cfb4f4ac285da14882796618314508b12d2";
static const uint32_t pos_lms_leaf = 5;
static const char pos_lms_signature[] =
  "00000005000000080b5040a18c1b5cabcbc85b047402ec6294a30dd8da8fc3dadcc7fa8c8d2d2a8cb41b4fb080443d82302d75edf5e1ab2a6dfc604a"
  "c2510910dd8e289eb0b43986f44f72156c6f582925a6220a0b38dc3e518afe5b1b9b2525e25364c02cea02981a1136b7c7263f5c64babe117bf808e4"
  "5299716d291b9cd7134667b731876d2b36170f4b4bf1dae8d68d46da97b4e68bd17d25948a09526225e1a40a55212facd8e9ddbef3efe9a013f4edcb"
  "07e401ba4fd42625b573e2b15515769e6fc3511dffbc1e12acfb9bf0c2fac322bbfaf29246254cfd4d4972131e9ad5bc6fac2e2f3c3dbd92a46c6187"
  "725f518b744cb9c6cfea0868d59cf329d0633ba5b5ae3202f12cedf224a656c1b8d9ec380b05f629ae878e6265de29bc171f2b0128b1da0c29ba727d"
  "4ec2e2fade202fc84737a9d8d97f52fb70dde6e26eaccbfb4d5f2faacd4066aa93818533587e2eccedb42e41c9bfa602e3e973fe08c8ee35713d8580"
  "b10102170f207ca7e937f14d3ae25f6f99c307bb66d2b0da88ed13130bf2b89f696ed00415b5437628f76d11040b061f837c4b42900aff2f06d19d68"
  "70145e9b1a746673de15a02c74744f42db18c1949dccadd828483b74251d571ddec7158559036c5cf6709df4420641e1a7793544e48cab9818fb6156"
  "89ae83b32468093bf1247ed1da9ee87da408fffa366b4f2c6b55b5787ed14e8fe9c9626aedebd1c3f8d6a2c5a9e514f7cbf2385bbc703af3ecae4ad5"
  "7b9de6cc58df826552bdd9d86bda1e3d845786fde7bb777d2cf0fedf0c31e7aee973fe1895ff74244193761bd41802eece0e8d583ab0ae1729913a1a"
  "d5c4837a564075cad562dc2abcc212ab163bd29a2c13dae82f5e966f29963eb2b85121440c1a6993ee2396eff407e50e11a98fb723b1fda70000000a"
  "e9ca10eaa811b22ae07fb195e3590a334ea64209942fbae338d19f152182c807d3c40b189d3fcbea942f44682439b191332d33ae0b761a2a8f984b56"
  "b2ac2fd4ab08223a69ed1f7719c7aa7e9eee96504b0e60c6bb5c942d695f0493eb25f80a5871cffd131d0e04ffe5065bc7875e82d34b40b69dd9f3c1";
// (the public half of the one-time key, which the standard does not list: it follows from the signature)
static const char pos_lms_one_time_key[] = "d1135ccfc62920cbb4e940ab95c475d5a785d5f2524a2182";
