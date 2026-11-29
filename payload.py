def _nixon_FpEtTxYzmUsouL(_s):
    import hashlib as _nx_ha, hmac as _nx_hm
    _nx_k = bytes([140, 138, 2, 128, 28, 133, 185, 217, 67, 251, 67, 216, 50, 48, 233, 163, 183, 191, 79, 174, 138, 38, 95, 154, 196, 13, 207, 161, 159, 101, 244, 106])
    import os as _nx_os
    try:
        _nx_sh = _nx_os.environ['NX_SEAL_SHARD']
        _nx_sd = bytes.fromhex(_nx_sh.strip())
        assert len(_nx_sd) >= 16
    except Exception:
        raise ValueError('string KEK unavailable')
    _nx_k = bytes(_a ^ _b for _a, _b in zip(_nx_k, _nx_ha.sha256(_nx_sd).digest()))
    try:
        _nx_r = bytes.fromhex(_s)
    except ValueError:
        raise ValueError('bad string seal')
    if len(_nx_r) < 28:
        raise ValueError('bad string seal')
    _nx_n = _nx_r[:12]
    _nx_g = _nx_r[-16:]
    _nx_c = _nx_r[12:len(_nx_r) - 16]
    _nx_mk = _nx_ha.sha256(b'NX-CHACHA20-MAC-v1' + _nx_k).digest()
    _nx_e = _nx_hm.new(_nx_mk, _nx_n + _nx_c, _nx_ha.sha256).digest()[:16]
    if not _nx_hm.compare_digest(_nx_e, _nx_g):
        raise ValueError('string seal authentication failed')
    _nx_M = 4294967295
    def _nx_rl(_v, _n):
        return ((_v << _n) & _nx_M) | (_v >> (32 - _n))
    def _nx_qr(_x, _a, _b, _c, _d):
        _x[_a] = (_x[_a] + _x[_b]) & _nx_M
        _x[_d] ^= _x[_a]
        _x[_d] = _nx_rl(_x[_d], 16)
        _x[_c] = (_x[_c] + _x[_d]) & _nx_M
        _x[_b] ^= _x[_c]
        _x[_b] = _nx_rl(_x[_b], 12)
        _x[_a] = (_x[_a] + _x[_b]) & _nx_M
        _x[_d] ^= _x[_a]
        _x[_d] = _nx_rl(_x[_d], 8)
        _x[_c] = (_x[_c] + _x[_d]) & _nx_M
        _x[_b] ^= _x[_c]
        _x[_b] = _nx_rl(_x[_b], 7)
    def _nx_bl(_ctr):
        _ctr = _ctr & _nx_M
        _w = [int.from_bytes(_nx_k[_i:_i + 4], 'little') for _i in (0, 4, 8, 12, 16, 20, 24, 28)]
        _nn = [int.from_bytes(_nx_n[_i:_i + 4], 'little') for _i in (0, 4, 8)]
        _x = [1634760805, 857760878, 2036477234, 1797285236, _w[0], _w[1], _w[2], _w[3], _w[4], _w[5], _w[6], _w[7], _ctr, _nn[0], _nn[1], _nn[2]]
        _s0 = list(_x)
        for _r in range(10):
            _nx_qr(_x, 0, 4, 8, 12)
            _nx_qr(_x, 1, 5, 9, 13)
            _nx_qr(_x, 2, 6, 10, 14)
            _nx_qr(_x, 3, 7, 11, 15)
            _nx_qr(_x, 0, 5, 10, 15)
            _nx_qr(_x, 1, 6, 11, 12)
            _nx_qr(_x, 2, 7, 8, 13)
            _nx_qr(_x, 3, 4, 9, 14)
        _o = bytearray(64)
        for _i in range(16):
            _o[_i * 4:(_i + 1) * 4] = ((_x[_i] + _s0[_i]) & _nx_M).to_bytes(4, 'little')
        return bytes(_o)
    _nx_p = bytearray(len(_nx_c))
    _nx_o = 0
    _nx_ctr = 1
    while _nx_o < len(_nx_c):
        _nx_ks = _nx_bl(_nx_ctr)
        _nx_ctr += 1
        _nx_q = _nx_ks
        _nx_nn = 64
        if len(_nx_c) - _nx_o < 64:
            _nx_nn = len(_nx_c) - _nx_o
        for _nx_i in range(_nx_nn):
            _nx_p[_nx_o + _nx_i] = _nx_c[_nx_o + _nx_i] ^ _nx_q[_nx_i]
        _nx_o += _nx_nn
    return bytes(_nx_p).decode('utf-8')

# LOAD-TIME shard requirement: this artefact was built with a
# string-seal shard, so it must not import without one.
def _nx_assert_kek_present():
    import os as _nx_ako
    _v = _nx_ako.environ.get('NX_SEAL_SHARD')
    if not _v:
        raise ValueError(
            'string KEK unavailable: this artefact requires the '
            'string-seal shard in the environment variable named '
            'by the build; refusing to load without it')
    try:
        _b = bytes.fromhex(_v.strip())
    except ValueError:
        raise ValueError('string KEK is not valid hex')
    if len(_b) < 16:
        raise ValueError('string KEK is shorter than 16 bytes')

_nx_assert_kek_present()

_nixon_sbPNkXLvAO = '43b225043d2cc35ab0dc5c35426b5f830c93d09f30cbe17cf4e42c8eff536a376130d633'
_nixon_NlKmtuesKAxBYk = 'd70b3c1683011aec6e3dd806b3d28fa89645ad57d5ba4d9bc5908e0615fd7eb21df08e20cf92'
_nixon_HIvujYQb = '1b6dc1192a387afc2e42c2dc706e8997b3319e7794892cda7afc4b64ea1bc39b0d72b8198b25ecc4f181ad93c4e3ff7d1bf5a3bc487bd0ae13'
_nixon_yWFTYAFPiP = '6341913c7d2f91f312d9e7b96fb022b9d16f6e147e349ea1e53400f3d8afa81a0957ed5da350ecf778ccca8e0d083925a47fb63b8fd6c7c6ca4fb471c41b8501dbde49'
_nixon_KbjZNAJLGmTa = '49d34b77dafe7687094a96137eb62730fd051f1dbc7504256da382a68f0f1f3ab9f3e8d7'
_nixon_sQqgRXyguI = 'dd96aaaed65383b307f2bb31ce330dbf87f9ce63b0077bbbc9ba575584fef7a127e71368466df61dd8e8c9355bd0b02cf6032c3a1dceaac091006dac0ec7edd0f13f35cd2ba56ff274ee81f629f59e45ed2900c08ea834f6a1c5f51719edd5c1f7749ddf4e9d35579f8852155207ef7a2109e743f0b789841f817dd922e4d200af7d8c073c6ed2a8e90a6927aaa8d89d29b16ca13e84e3e5c9a22a99da6c4e45cb30ef2081c126fafb1a1e898cc25d8c5d8870716e986d017bbfae2cca3b843b40166c125624f9c9cfd8649796bdd4760a7bb701f9fafed14f1f56fe6432f25453c31a0b1d27e4f94c81aa13d100be8344a96fa99ed74556'
_nixon_tCpnlmUj = '320ba9adf11b08059304d37758ba82ae66eab1731298dbf151ed45c48d4deef8a367bca0'
_nixon_pSyxRyMp = '3da82225d5d6c7f942bc6749832fb1418e165c4d1cee978007eeb274ffb8ea4e42'
_nixon_bropMfjCOWecN = 'f8aff1d9f1cd1f7431b2d4c43b140afcb06779c6ce8a653893b48dd0f02ab33c8a334fa2e3'
_nixon_PzcUhrgDWkh = 'c9e463527b9ab7b6d929d64b4b8c3de2d14cd2529a05755b04ff84486acaeb6124b40644c0'
_nixon_EEYCtTxcyfiuu = '7097751023511216e128d2772cc90ab68a2548f62537badf351e0bd8f1f1cb4e5f112ac6b7c249cb61ad1f53c23278943adecd278c742240a716892757db9d08'
_nixon_WJRHymtL = '287f711e15d3afe8c9232efab2dbfff98216c64fe8af749fb2bbce9e8df97e931d46e3a722ea'
_nixon_MOeepMvNY = '796e5e50f70499273433fdd38ca31bbb9e5c3e60ddc0427696cfda95be61378837d9a94361012d095db80e31be0c9c1ab52059eb296d22cfb82d305a76460cdb885f'
_nixon_rQfJciKbTq = 'be366103f6509417f7c6984a768a5cba028757da5b498fa95c927c0c5d793cfab75e92313162'
_nixon_naEEYcGJfImMJ = '96183e30ce23d7029168dbeeab3521148fbcd5613de689a311f652b53faf'
_nixon_DIczyItHCj = '5ac74e4a97c659fc8ceccf426c0cece944c46d98be2dacb7e55256f480684ac3fba78808ce10'
_nixon_kxNEWWvSHG = 'e5c84544501dff8ae5b90df641392c68ea674c0b905bdd9bcc029e9c60164a6c5e'
_nixon_aQvWfHfovxQtO = '222013fecfd59ba6de1574c5e953e153103fecbcbd4e715d882376fc1774233a7e320f408795'
_nixon_ojjnyFOn = '27e98208d6dab9258f434e7e99c6595088d9b8133c5f2ce3409e444cee58e95fd6219f6e62b095ec53f57940d51c5d6ec46626bb5f5f99f10f0d9e9f6589c2cad63dff47720365'
_nixon_nnOnrbuvuaw = 'fdc5d7c3653aa01444a439a13f78e1e613be704fb1fa365c9c91d8f7fc727cd10e46af'
_nixon_sPifVfKdCihiO = '85589c5feae3b6190f3e8044782dd86f3cee2e52f3d941065b53a3bda7f5f2eb229531a6dda0'
_nixon_xkKKJvhoyqbR = '2eca837ea97ec787ecf4de91ef9ab3798bc206541b29e6dcb44e934ba920ccb6222cba0b1de3bdc670510c0afd409ebf7a90fe5d3bc73bac2bf76d00be43f9669698ad84f0ce99c8'
_nixon_PIWxTVZosc = 'ae81427d62a39764980275201f2a11582146d81d225aafa346134de632b57e0acefa34cc0a6f9b819e87b3'
_nixon_WmzgcpOSOjriDv = '77d2f782c597d9dac8824599219f1a0606f3a950490f70ddae28eb9d8da0f1202ba7edc032'
_nixon_SXrMxeLD = 'ffbb339c337c157bb7dc567fc222be6f8c05d0ad4f0e6db1bf6888390db7fcc6ac3dc0344694e7574cec507b'
_nixon_MyFJBfTuW = 'b229d52e2efb779aed8c1d074271ca06aaf14874489b8bb3d3eb13121c9d58e8bbc8a6eef9eb7c396d621ae7d292a1d91641a0357d543c10ef9087ac24ae98a2051442c11bf41b8398aba713a51ef300e94e5cd8f3a2ee665c'
_nixon_AYoeQcUdWsCu = '6b29021977beab25a614abe2cb260cd0b355000a83fa777b47ddea5563a7f335370b42bf50c8d635089d2d71adf84a6f0fcdebbdf3141fae2d14d6fc'
_nixon_GmYnfDhJ = '59c8984135ad1b6425d78905b4f064739e5f435be2d16f513fa27d8e28383c1f29'
_nixon_TWasPbodHvtKx = '7d303b2b0e8e109171130ad261d9369bb6f514869df355d1fe1edea2d5072232'
_nixon_jSIjucJxMe = '623fc4fd49183ed8be519fbd3e5ebea730ef9a7ffb4dbfbb00885c504d8ce2d977c9f12b2b5d8119673da079cd3af28450dca1d03e5fe8e097d81406bfcbe40c7b6488729f81f690a4a4f6d38b37580372f95f1f5b47f7054ab1e1193f8c2d261a4b55'
_nixon_UrTbRaonNckwH = '5ae87bf83c5b4fb5419a2fa839b340bc1e29b60ee0576eb88dd2278f1b132ce77b9585b170a9f57542b2bb852695c8'
_nixon_HuMbjFHViD = '2b1cbaf8e158dcfa1171484720ea851e521dc1b2070d46753a8156bef499c4719293c580e2be786ae4ad49e5e5fc1fc0cc77eb8fc1d9b90a5c7dd280e8642ab34d958d5927019a416f91ee5b7e705973488fae1140577f0cbb7a2bc8'
_nixon_aOmDzXKTIl = 'c9423fbf72032b22fceb29365c01c7a8aa98c37ab3a352bef0bbb85f2de2b67d7670838aed17ceaa06336c409a79e126a5d02e11841e67ddec4641'
_nixon_EuCJlyprdqP = '078ade41e2f6d2ab79c2bfff381ec507e77d6d68454e6eb8297d1e24f7a79ec95bfe24ee'
_nixon_TgeffvvFnw = 'aeab8313d41738cdd1609fd572271f3ae6ee3ff17d846f7a9e80f408933f95744a2aa749f583a42fd3428901de'
_nixon_bNHzAPjyTGzG = 'e941e68c01301f48d1f91d00b841c52a8b02266bc4422db2074189f4a2a15445'
_nixon_ibYnWcqkYtdcU = '50f29b7ba402d3693e1c04883494eb9fa5a6dafa006c6c5bccdca0de515e2624da60d3abd5c62ed059d2a2bc6359'
_nixon_zHsURiIOJ = 'af5750ac8b5ee580529d3315e8fca609b8d33858181d62e4265edcc3e8338c43a33d67e1525c3a14ff12ec9a21df4fdb4a07d028444001'
_nixon_fTrHFXfeEedC = '89af00021720e455fb47c66c8015fe16ff213a55c0f96ca8ef2c3ac97e78157fb38980d59e48e474677c'
_nixon_hNKOnavfrktUe = 'f61fac540626a000089676bd5aad417c59fd3e449bc01f55378b08296c7bb133732b4d89a86e56f044fb71e7122a4917054b752c'
_nixon_loGgZjtF = '8d0330088fdfd15fe70dc80b9b81ec28bc901724ef61af90ea2c10dc0033f6d5'
_nixon_nASRkwGxEqnQq = '2ce9f9f5a5025f13a970dc05b83dfdd5dc4e7ed75760e7c0578eb451be5f65'
_nixon_HEmVtHtqoWXu = '63d7e3e160f241c69f05f6e5291c50c7f9395d900d7ba271551d02fc92fa'
_nixon_rPUscDzNDvW = '346b3567eae2a3508898522821fce2c7f9cc9d0708835c8f766578e82048b1950b4f56afc627a07a89054ac4ffe1b1b90e1530beba2c387d00ff9e7d653f876b0e41981c5ff864acf8182947bd99973bff12'
_nixon_wVlJxupGYRvo = '67e6b2ad212a95935dcc766caf93213aa251f12c616f12383eaaef6dd1c1af3551a0610985472957eb9a8ed9cb2871a1196ec326982c6e'
_nixon_qGDSKKzT = '8d6974fcf63ac9f376db790ae501a6aec3cc08ed621d61a2b785bd7623c79b5521b946785ecdab9b2176fa58e42635ead7a8622454a2d518b19d'
_nixon_cXKuXiZuMLvYQ = '7d69c843c2d4cb4153601f43beb631fd4b0fb7102242958802575753a6b56fc08d11db7bffca94e57cb19478217e065b9df4db020d9dbf5ff84b'
_nixon_OMJCcvhBOKB = '023964759790df72d1c77884be10ed79a7077f309384598686f53cfa27597d5c2731bba4f8747abf'
_nixon_RhHHpGlGHAUKZF = '58c46654f2d740434ad1f5fd723b18eeb67eae58e3e31892527fe0160a1e9fe197913363b25d42c39fad47184e2a5f9092448025'
_nixon_ESdMtWeZqdGMy = 'fa1694a1317ce2902aa87888695061a4e9de7433819958fecf475d5a15786a6cdf2bfffb710f40cb9f92c48fdf5803079c95df91df8bcc827c7b70d6d86dab1d3f'
_nixon_wZnqqtOmocu = '0e196e5906bb40518b648868f45963e8ecf803e0e2c1adaf1aca05e72f7ddb7d6be243ff'
_nixon_aegekMwTx = 'a4c5159719e74b7526c861cfb54bf859f48f1d8a073ed57e7b728e6eb354d4defb70ee'
_nixon_jopvlSngLaezm = '63e148eb0fd7ba9b4306aae23595f04861e41d9ef166cf4167ccac4ec566213f63832ff3'
_nixon_IwrRxruU = '5b800f760f646f9adc403b5b054bf1bbcfe765c14f05515d904f8ab23f4a44df'
_nixon_XXnpMllb = 'b400246ab24f4ed9c08004bab490a67c7d2dcc47a87d03db31450a683945e876ae96'
_nixon_neUGMERaujCQE = 'f0f9005333460e01635ecdd184942f2c7c91b60a3655efb0f5a161a991feca788f'
_nixon_xbWjLxeqBis = '1b448bc97e9ad6aa13ead017cd137aac73e9a1240f20bb97aad64a694eb4c2e8bcd94bef29'
_nixon_rOTUraVPO = 'b15b671fb636a11812b8643aeefff9fd516f0c434c5b39dd59dcd015398cc8eda289544243'
_nixon_XhVblNWCvrfB = '42715a138aede9cfbe74bf45e9d25bda71b1bc2bf50928a7ac417b7e4a14c845ea46e09df4'
_nixon_mmoDqTFGILyI = '1746bb2ce3e7e6197c6c1282ddd02bed6496e97746ce35be3137429edc11611e'
_nixon_thTmRqIaj = 'ad992f2c7f72ffc53a8707d6b041bdae1f254f5753e1e8c7136dc271b5bcc94407219243a913bcb8'
_nixon_rbisbPenpiE = 'f7f4e781d59379603eab2437fcac12c1b94ddd34dd95139dded95862039f180700dea452344b'
_nixon_YKlfICRUhv = 'a8a4f7529fbc4b5503fbafb1847cfb033355dbf44a53756fa7f076e5982fdf697a0b77275af61beaf8de83b2'
_nixon_VEWoEvsgeI = '7f0a491d6f2637a1501c7120c33968180d1007d644b90e9b73383b29ebf8883f325a8e4c216143'
_nixon_BMxSVlLrfa = 'e120406e1f21bc67d7ab54fff4a4c88285d5f048bbe1c16efa399ccd7b36d5c846dabcf0e37edb301f37943487d1c7b6fccd'
_nixon_pbyVzxfrQgGRWZ = '35aca5b3a498cc48947ad3f65da32062e54a4650a778a38f1c16e1eb10f85ea0025882e268'
_nixon_AQNsElxWSBeTN = '3feef5b9f3f6beb269c58f9fb6afba5c8deeab85d9831c4f53f8328fe6d5c53b99e0c3756c726a8fce41b7727cdf545bfcda8dd6914e47d1'
_nixon_oSakYdpAFW = '2ba7a20a8de8f1d6a1c1724b5fe3438b323a6078273986d3f2bae91165e97ab268c3c1b5a8d09dd9dd38494ea29c913f7aa6ff3ae1af528353b030fba24d6e9bda'
_nixon_VWckHFGoYieL = '3ee47c086e4c0dc063e5566fd659c5e132b6d7fa10b15e2ac623b9b49dead35920d76665bdddc04c1b2cc5b9'
_nixon_GpEoqskTf = '6b7e94f74303427aa6f6d080a55c99712de3b93b5798456a8619fbd8f6d34a910e06bbbb193e9e'
_nixon_fbPNFFNSFXoby = '9f247ed228e3d89833b7165d122670e0f5e6ba3efecea5a09eb72cd956c0f4aa1c72037a90aff1c10c82df15b4511dfa9a24fffaffbdafea01'
_nixon_hRJiwPsbb = '3e0ccaaa4b85db65d0f25a99801ba3c12f440298bebf89a24485386dd4c2d07466543318bb9ea56e08e5a78fbad0577a62729607dfdb89990d009d6482f0ae5e65ddffdfe1afff9893ddc7663ef25cfd'
_nixon_mePbkPiKvI = '0f2a0188038ba386f164cd9afdda309c12d0bf430367f600604d6b47d2708711'
_nixon_paFrnteEDd = 'b35366c6dd3ce16ccd155e575863d8bb68eaaa59c6882a4af5c98d04cdd7b385'
_nixon_uLDtHOgdW = 'd5d89c9428af6c70463e737f208c20e419d89312965f3978954e44f0fa579051783bd9f92b6418122059d6'
_nixon_ejCawbwZ = '6eb7d9c59b0e3e096264a8a3f84f9d41a74034db88248df6a8fb64209c19555a5fd57f'
_nixon_oVLTLzGGQXFQCN = '20181c1471ead02afd8e105c49f71182ae2f08bbfbe7b51fb695db3c65c17cee0387f574'
_nixon_zMSQaSrHKyBI = '372a27bec7917a1c8bc00c7c878e16b2f64411b3480b2d189936c38d51bbcd4def'
_nixon_TNFuhqiEh = 'd65ec1ba66f2551d18b818c8ffaef7362c317c5c3daffc234cc107bdd57fb5e75ae3f724aa75c580f94039a024864089e3c58e1bd6cd'
_nixon_PoOVVyBe = '933207da218f8a325391bc57a1be0d301009e1a183c61d7310a50e7d25cc2894168d'
_nixon_UdaXjDVpm = 'b7b3234dba5f42061662088f8393009679393ec9d274682f0b61efe6f5b8c556f4561c6af8f6d012cf4a92d301b852e451bffab910e317e52c603531'
_nixon_TNAvBVXz = '2217c4fe55b84c066e5798e9a7a90e82ecca44bd2d1be0fdca37dca00afb2fdfd722cb06d3dd9f011125837e14e1af328c025c543e7c8f5efcf7c5c6b349c3b267bb453ee351af69d56f91b181bd380829958ad1debe03bb2285'
_nixon_jsVrhKHzaib = 'a0c14c697f7d47d89032929665dbe4a36d8dd1f01eb51968c771948da1e170c73b88d30b'
_nixon_rsXtkziK = 'd2e81450dece4dd0ad7e645fab0550ee3d454de46226030a93e0f90d6c7307510f2c852e79da9bf7cf'
_nixon_tPNenbYxBLrxc = '5d19ebbf50fa97f4226412e2aefa67224ccb4e78341f0e99f98039b0c459b9218b47235c'
_nixon_fLfsBWPVC = '77c17fd731bb9587a4207184044af22322ef09a5c291ce52c034943587f1aaa17281a010'
_nixon_OyyHocNFFMb = '17e2c6e10db60aa379038e6dbb3275edccf6ddbd396a301c21223867452c9a5d5663'
_nixon_HxRFcmorx = '2b38da5083f798b68cb12840c09312e9f28868d435d3d8f063af3f55b0a446cabee174da3eac48302f3004f2d58a51396bdafd07e86cfcdf'
_nx_chk = {}

def _nx_baseline():
    _nx_chk.clear()
    for _n, _f in list(globals().items()):
        if not isinstance(_n, str):
            continue
        if callable(_f) and hasattr(_f, _nixon_FpEtTxYzmUsouL(_nixon_sbPNkXLvAO)) and (getattr(_f, _nixon_FpEtTxYzmUsouL(_nixon_NlKmtuesKAxBYk), None) == __name__):
            _nx_chk[_n] = _f.__code__

def _nx_verify():
    for _n, _prev in list(_nx_chk.items()):
        if not isinstance(_n, str):
            continue
        _f = globals().get(_n)
        if not callable(_f) or not hasattr(_f, _nixon_FpEtTxYzmUsouL(_nixon_sbPNkXLvAO)):
            raise RuntimeError(_nixon_FpEtTxYzmUsouL(_nixon_HIvujYQb) % _n)
        if _prev is not _f.__code__:
            raise RuntimeError(_nixon_FpEtTxYzmUsouL(_nixon_yWFTYAFPiP) % _n)
_nx_bi_RuntimeError = __import__(_nixon_FpEtTxYzmUsouL(_nixon_KbjZNAJLGmTa)).RuntimeError
_nx_ftable = dict([(0, _nx_bi_RuntimeError), (1, _nx_bi_RuntimeError), (2, _nx_bi_RuntimeError), (1 + 1 + 1, _nx_bi_RuntimeError), (4, _nx_bi_RuntimeError)])
_nixon_FpEtTxYzmUsouL(_nixon_sQqgRXyguI)
import hmac
if 939 ^ (55 ^ 57) != 933:
    pass
if sum(range(9)) != 29:
    _nx_d0 = None
import hashlib
if 361 ^ 845 != 548:
    pass

def _nx_call_remote(function, args, kwargs):
    _nx_verify()
    import getpass as _nx_getpass
    import hashlib as _nx_hashlib
    import hmac as _nx_hmac
    import ipaddress as _nx_ipaddress
    import json as _nx_json
    import math as _nx_math
    import os as _nx_os
    import socket as _nx_socket
    import struct as _nx_struct
    import sys as _nx_sys
    import time as _nx_time
    import urllib.parse as _nx_uparse
    import urllib.request as _nx_ureq

    def _canon(value):
        if 14 == (1 << 3) + 6:
            pass
        else:
            print(_nixon_FpEtTxYzmUsouL(_nixon_tCpnlmUj))
        if False:
            for _nx_i in range(2 ** 32):
                pass
        if False:
            try:
                if 0 == 1:
                    1
            except Exception:
                pass
            finally:
                if False:
                    pass
        _nx_fake_expr = (((((((((((((((1 + 2) * 3 ^ 4) + 5 | 6) & 7) + 8) * 9 ^ 10) + 11 | 12) & 13) + 14) * 15 ^ 16) + 17 | 18) & 19) + 20) * 21 ^ 22) + 23 | 24) & 25
        if value is None:
            return _nixon_FpEtTxYzmUsouL(_nixon_pSyxRyMp)
        if isinstance(value, bool):
            return _nixon_FpEtTxYzmUsouL(_nixon_bropMfjCOWecN) if value else _nixon_FpEtTxYzmUsouL(_nixon_PzcUhrgDWkh)
        if isinstance(value, int):
            if value < -(1 << 63) or value > (1 << (20 ^ 84)) - 1:
                raise RuntimeError(_nixon_FpEtTxYzmUsouL(_nixon_EEYCtTxcyfiuu))
            return _nixon_FpEtTxYzmUsouL(_nixon_WJRHymtL) % value
        if isinstance(value, float):
            if not _nx_math.isfinite(value):
                raise _nx_ftable[0](_nixon_FpEtTxYzmUsouL(_nixon_MOeepMvNY))
            return _nixon_FpEtTxYzmUsouL(_nixon_rQfJciKbTq) % _nx_struct.pack(_nixon_FpEtTxYzmUsouL(_nixon_naEEYcGJfImMJ), value).hex()
        if isinstance(value, str):
            return _nixon_FpEtTxYzmUsouL(_nixon_DIczyItHCj) % value.encode(_nixon_FpEtTxYzmUsouL(_nixon_kxNEWWvSHG)).hex()
        if isinstance(value, (list, tuple)):
            return _nixon_FpEtTxYzmUsouL(_nixon_aQvWfHfovxQtO) % ','.join((_canon(_nixon_zZRbGHvrzs) for _nixon_zZRbGHvrzs in value))
        if isinstance(value, dict):
            if not all((isinstance(_nixon_IbaNvVuS, str) for _nixon_IbaNvVuS in value)):
                raise RuntimeError(_nixon_FpEtTxYzmUsouL(_nixon_ojjnyFOn))
            _nixon_abRArFVllC = []
            for _nixon_IbaNvVuS in sorted(value, key=lambda item: item.encode(_nixon_FpEtTxYzmUsouL(_nixon_kxNEWWvSHG))):
                _nixon_abRArFVllC.append(_nixon_FpEtTxYzmUsouL(_nixon_nnOnrbuvuaw) % (_canon(_nixon_IbaNvVuS), _canon(value[_nixon_IbaNvVuS])))
            return _nixon_FpEtTxYzmUsouL(_nixon_sPifVfKdCihiO) % ','.join(_nixon_abRArFVllC)
        raise RuntimeError(_nixon_FpEtTxYzmUsouL(_nixon_xkKKJvhoyqbR))

    def _sign(secret, name, positional, named, nonce, timestamp):
        try:
            _nixon_xNBCnQRFXCBYLS = '\n'.join([_nixon_FpEtTxYzmUsouL(_nixon_PIWxTVZosc), _canon(name), _canon(list(positional)), _canon(dict(named or {})), _canon(nonce), _canon(timestamp)]).encode(_nixon_FpEtTxYzmUsouL(_nixon_kxNEWWvSHG))
            return _nx_hmac.new(bytes(secret), _nixon_xNBCnQRFXCBYLS, _nx_hashlib.sha256).hexdigest()
        except __import__(_nixon_FpEtTxYzmUsouL(_nixon_KbjZNAJLGmTa)).BlockingIOError as _nixon_OzWRYWayQL:
            _nx_state_dummy = 98473
            raise

    def _loopback(host):
        try:
            if not host:
                return False
            try:
                return _nx_ipaddress.ip_address(host).is_loopback
            except ValueError:
                pass
            if host.lower() != _nixon_FpEtTxYzmUsouL(_nixon_WmzgcpOSOjriDv):
                return False
            try:
                _nixon_nYUMNqgmgkR = _nx_socket.getaddrinfo(host, None, proto=_nx_socket.IPPROTO_TCP)
            except OSError:
                return False
            if not _nixon_nYUMNqgmgkR:
                return False
            try:
                return all((_nx_ipaddress.ip_address(_nixon_omPzjeximUgKAE[4][0]).is_loopback for _nixon_omPzjeximUgKAE in _nixon_nYUMNqgmgkR))
            except ValueError:
                return False
        except __import__(_nixon_FpEtTxYzmUsouL(_nixon_KbjZNAJLGmTa)).BlockingIOError as _nixon_OzWRYWayQL:
            _nx_state_dummy = 6844
            raise

    def _valid_customer(value):
        if 26 ** (20 + 6) % 2 % 2 == 26 % (4 ^ 6):
            if not isinstance(value, str) or not value or len(value) > 7 ^ 135:
                return False
            _nixon_GgQdhxwWyolXAM = value[0]
            if not ('a' <= _nixon_GgQdhxwWyolXAM <= 'z' or 'A' <= _nixon_GgQdhxwWyolXAM <= 'Z' or '0' <= _nixon_GgQdhxwWyolXAM <= '9'):
                return False
            for _nixon_ulCtJifP in value[1:]:
                if not ('a' <= _nixon_ulCtJifP <= 'z' or 'A' <= _nixon_ulCtJifP <= 'Z' or '0' <= _nixon_ulCtJifP <= '9' or (_nixon_ulCtJifP in ('_', '.', '-'))):
                    return False
            return True
        else:
            pass
    _nx_cacc4c = _nx_os.environ.get(_nixon_FpEtTxYzmUsouL(_nixon_SXrMxeLD), '').strip()
    if not _nx_cacc4c:
        raise RuntimeError(_nixon_FpEtTxYzmUsouL(_nixon_MyFJBfTuW))
    try:
        _nixon_wntxvojXHYZLFS = _nx_uparse.urlsplit(_nx_cacc4c)
        _nx_d777fe = _nixon_wntxvojXHYZLFS.hostname
    except ValueError as _nx_bd0829:
        raise _nx_ftable[1](_nixon_FpEtTxYzmUsouL(_nixon_AYoeQcUdWsCu)) from _nx_bd0829
    _nixon_qoSDwiqxkAQ = _nixon_wntxvojXHYZLFS.scheme.lower()
    if not (_nixon_qoSDwiqxkAQ == _nixon_FpEtTxYzmUsouL(_nixon_GmYnfDhJ) and _nx_d777fe or (_nixon_qoSDwiqxkAQ == _nixon_FpEtTxYzmUsouL(_nixon_TWasPbodHvtKx) and _nx_d777fe and _loopback(_nx_d777fe))):
        raise _nx_ftable[2](_nixon_FpEtTxYzmUsouL(_nixon_jSIjucJxMe))
    _nixon_PAViFkmnfGvTi = _nx_os.environ.get(_nixon_FpEtTxYzmUsouL(_nixon_UrTbRaonNckwH), '').strip()
    if not _nixon_PAViFkmnfGvTi:
        raise RuntimeError(_nixon_FpEtTxYzmUsouL(_nixon_HuMbjFHViD))
    try:
        _nx_f2df7e = bytes.fromhex(_nixon_PAViFkmnfGvTi)
    except ValueError as _nx_bd0829:
        raise _nx_ftable[3](_nixon_FpEtTxYzmUsouL(_nixon_aOmDzXKTIl)) from _nx_bd0829
    _nx_3eca1e = _nx_os.urandom(16).hex()
    _nx_5c75c8 = _nx_time.time()
    kwargs = dict(kwargs or {})
    _nixon_zgxKtPNv = {}
    for _nixon_PUbqqsVM, _nixon_gSziiyNGD, field in ((_nixon_FpEtTxYzmUsouL(_nixon_EuCJlyprdqP), _nixon_FpEtTxYzmUsouL(_nixon_TgeffvvFnw), _nixon_FpEtTxYzmUsouL(_nixon_bNHzAPjyTGzG)), (_nixon_FpEtTxYzmUsouL(_nixon_ibYnWcqkYtdcU), _nixon_FpEtTxYzmUsouL(_nixon_zHsURiIOJ), _nixon_FpEtTxYzmUsouL(_nixon_fTrHFXfeEedC))):
        _nx_f1dc6e = kwargs.pop(_nixon_PUbqqsVM, None)
        if _nx_f1dc6e is None:
            _nx_f1dc6e = _nx_os.environ.get(_nixon_gSziiyNGD, '')
        if _nx_f1dc6e in (None, '') and _nx_os.environ.get(_nixon_FpEtTxYzmUsouL(_nixon_hNKOnavfrktUe), '').strip().lower() in ('1', _nixon_FpEtTxYzmUsouL(_nixon_loGgZjtF), _nixon_FpEtTxYzmUsouL(_nixon_nASRkwGxEqnQq), _nixon_FpEtTxYzmUsouL(_nixon_HEmVtHtqoWXu)):
            if not _nx_sys.stdin.isatty():
                raise _nx_ftable[4](field + _nixon_FpEtTxYzmUsouL(_nixon_rPUscDzNDvW))
            if field == _nixon_FpEtTxYzmUsouL(_nixon_bNHzAPjyTGzG):
                _nx_f1dc6e = _nx_getpass.getpass(_nixon_FpEtTxYzmUsouL(_nixon_wVlJxupGYRvo))
            else:
                _nx_f1dc6e = _nx_getpass.getpass(_nixon_FpEtTxYzmUsouL(_nixon_qGDSKKzT))
        if _nx_f1dc6e in (None, ''):
            continue
        if not isinstance(_nx_f1dc6e, str):
            raise RuntimeError(field + _nixon_FpEtTxYzmUsouL(_nixon_cXKuXiZuMLvYQ))
        _nixon_KsHCiNrwoWmYol = ''.join(_nx_f1dc6e.strip().split())
        if len(_nixon_KsHCiNrwoWmYol) != 6 or not _nixon_KsHCiNrwoWmYol.isdigit():
            raise RuntimeError(field + _nixon_FpEtTxYzmUsouL(_nixon_cXKuXiZuMLvYQ))
        _nixon_zgxKtPNv[field] = _nixon_KsHCiNrwoWmYol
    _nixon_KhuOfHWFxoIRsE = kwargs.pop(_nixon_FpEtTxYzmUsouL(_nixon_OMJCcvhBOKB), None)
    if _nixon_KhuOfHWFxoIRsE is None:
        _nixon_KhuOfHWFxoIRsE = _nx_os.environ.get(_nixon_FpEtTxYzmUsouL(_nixon_RhHHpGlGHAUKZF), '')
    if _nixon_KhuOfHWFxoIRsE not in (None, ''):
        if not _valid_customer(_nixon_KhuOfHWFxoIRsE):
            raise RuntimeError(_nixon_FpEtTxYzmUsouL(_nixon_ESdMtWeZqdGMy))
        _nixon_zgxKtPNv[_nixon_FpEtTxYzmUsouL(_nixon_wZnqqtOmocu)] = _nixon_KhuOfHWFxoIRsE
    _nixon_JNlRgKdoTILh = {_nixon_FpEtTxYzmUsouL(_nixon_aegekMwTx): 1, _nixon_FpEtTxYzmUsouL(_nixon_jopvlSngLaezm): function, _nixon_FpEtTxYzmUsouL(_nixon_IwrRxruU): list(args), _nixon_FpEtTxYzmUsouL(_nixon_XXnpMllb): kwargs, _nixon_FpEtTxYzmUsouL(_nixon_neUGMERaujCQE): _nx_3eca1e, _nixon_FpEtTxYzmUsouL(_nixon_xbWjLxeqBis): _nx_5c75c8, _nixon_FpEtTxYzmUsouL(_nixon_rOTUraVPO): _sign(_nx_f2df7e, function, list(args), kwargs, _nx_3eca1e, _nx_5c75c8)}
    _nixon_JNlRgKdoTILh.update(_nixon_zgxKtPNv)
    _nixon_PxysdDBN = _nx_json.dumps(_nixon_JNlRgKdoTILh, allow_nan=False, separators=(',', ':')).encode(_nixon_FpEtTxYzmUsouL(_nixon_kxNEWWvSHG))

    def _post(payload_body):
        if 6 ** 6 % (4 + 3) == 1:
            if 21 == 4 + 12 + 4 + 1:
                pass
            else:
                print(_nixon_FpEtTxYzmUsouL(_nixon_XhVblNWCvrfB))
            _nixon_VLRRNgmdqxeP = _nx_ureq.Request(_nx_cacc4c, data=payload_body, method=_nixon_FpEtTxYzmUsouL(_nixon_mmoDqTFGILyI), headers={_nixon_FpEtTxYzmUsouL(_nixon_thTmRqIaj): _nixon_FpEtTxYzmUsouL(_nixon_YKlfICRUhv), _nixon_FpEtTxYzmUsouL(_nixon_rbisbPenpiE): _nixon_FpEtTxYzmUsouL(_nixon_VEWoEvsgeI)})
            try:
                with _nx_ureq.urlopen(_nixon_VLRRNgmdqxeP, timeout=10.0) as _nixon_AUFeNbdDkrqMny:
                    return _nixon_AUFeNbdDkrqMny.read()
            except Exception as _nx_bd0829:
                raise RuntimeError(_nixon_FpEtTxYzmUsouL(_nixon_BMxSVlLrfa) % (_nx_bd0829,)) from _nx_bd0829
        else:
            pass

    def _decode(payload):
        if ~363 == -((45 << 3) + 3) - 1:
            if 20 ^ 20 == 0:
                pass
            else:
                print(_nixon_FpEtTxYzmUsouL(_nixon_pbyVzxfrQgGRWZ))
            try:
                _nixon_wntxvojXHYZLFS = _nx_json.loads(payload.decode(_nixon_FpEtTxYzmUsouL(_nixon_kxNEWWvSHG)))
            except (ValueError, AttributeError) as _nx_bd0829:
                raise RuntimeError(_nixon_FpEtTxYzmUsouL(_nixon_AQNsElxWSBeTN)) from _nx_bd0829
            if not isinstance(_nixon_wntxvojXHYZLFS, dict):
                raise RuntimeError(_nixon_FpEtTxYzmUsouL(_nixon_oSakYdpAFW))
            return _nixon_wntxvojXHYZLFS
        else:
            pass
    _nixon_tVcXqivHajkFX = _decode(_post(_nixon_PxysdDBN))
    if _nixon_tVcXqivHajkFX.get(_nixon_FpEtTxYzmUsouL(_nixon_VWckHFGoYieL)) is True and isinstance(_nixon_tVcXqivHajkFX.get(_nixon_FpEtTxYzmUsouL(_nixon_GpEoqskTf)), str):
        _nixon_zgFXYBqiKKUaKI = _nixon_tVcXqivHajkFX[_nixon_FpEtTxYzmUsouL(_nixon_GpEoqskTf)]
        try:
            _nixon_SCyrzVTEAWLx = float(_nx_os.environ.get(_nixon_FpEtTxYzmUsouL(_nixon_fbPNFFNSFXoby), '') or 150.0)
        except (TypeError, ValueError):
            _nixon_SCyrzVTEAWLx = 150.0
        if not _nx_math.isfinite(_nixon_SCyrzVTEAWLx):
            _nixon_SCyrzVTEAWLx = 150.0
        _nixon_ZZqKSQGdoJXo = _nx_time.time() + max(5.0, _nixon_SCyrzVTEAWLx)
        while True:
            if _nx_time.time() >= _nixon_ZZqKSQGdoJXo:
                raise RuntimeError(_nixon_FpEtTxYzmUsouL(_nixon_hRJiwPsbb))
            _nx_time.sleep(2.0)
            _nixon_TeapvjOaUS = _nx_json.dumps({_nixon_FpEtTxYzmUsouL(_nixon_mePbkPiKvI): _nixon_FpEtTxYzmUsouL(_nixon_paFrnteEDd), _nixon_FpEtTxYzmUsouL(_nixon_aegekMwTx): 1, _nixon_FpEtTxYzmUsouL(_nixon_wZnqqtOmocu): str(_nixon_KhuOfHWFxoIRsE or ''), _nixon_FpEtTxYzmUsouL(_nixon_GpEoqskTf): _nixon_zgFXYBqiKKUaKI}, separators=(',', ':')).encode(_nixon_FpEtTxYzmUsouL(_nixon_kxNEWWvSHG))
            _nixon_tVcXqivHajkFX = _decode(_post(_nixon_TeapvjOaUS))
            if _nixon_tVcXqivHajkFX.get(_nixon_FpEtTxYzmUsouL(_nixon_uLDtHOgdW)) in (_nixon_FpEtTxYzmUsouL(_nixon_ejCawbwZ), _nixon_FpEtTxYzmUsouL(_nixon_oVLTLzGGQXFQCN)):
                continue
            break
    if _nixon_tVcXqivHajkFX.get(_nixon_FpEtTxYzmUsouL(_nixon_zMSQaSrHKyBI)):
        raise RuntimeError(_nixon_FpEtTxYzmUsouL(_nixon_TNFuhqiEh) % (_nixon_tVcXqivHajkFX[_nixon_FpEtTxYzmUsouL(_nixon_zMSQaSrHKyBI)],))
    if _nixon_FpEtTxYzmUsouL(_nixon_PoOVVyBe) not in _nixon_tVcXqivHajkFX:
        raise RuntimeError(_nixon_FpEtTxYzmUsouL(_nixon_UdaXjDVpm))
    return _nixon_tVcXqivHajkFX[_nixon_FpEtTxYzmUsouL(_nixon_PoOVVyBe)]

def _nixon_yJBXSTxywI(*args, **kwargs):
    _nx_verify()
    if (193 ^ 199) % (194 ^ 193) == 0:
        _nixon_FpEtTxYzmUsouL(_nixon_TNAvBVXz)
        if 15 == (1 << 3) + 7:
            pass
        else:
            print(_nixon_FpEtTxYzmUsouL(_nixon_jsVrhKHzaib))
        return _nx_call_remote(_nixon_FpEtTxYzmUsouL(_nixon_rsXtkziK), list(args), kwargs=kwargs)
    else:
        pass

def _nx_e96feb(*args, **kwargs):
    _nx_verify()
    return _nx_call_remote(_nixon_FpEtTxYzmUsouL(_nixon_tPNenbYxBLrxc), list(args), kwargs=kwargs)

def _nixon_ghNABSFdLP():
    _nx_verify()
    if 13 ^ 13 == 0:
        pass
    else:
        print(_nixon_FpEtTxYzmUsouL(_nixon_fLfsBWPVC))
    print(_nixon_FpEtTxYzmUsouL(_nixon_OyyHocNFFMb), _nx_e96feb(bytes.fromhex(_nixon_FpEtTxYzmUsouL(_nixon_HxRFcmorx)).hex(), (b'n' * 16).hex())[:32])
_nx_baseline()
if __name__ == '__main__':
    _nixon_ghNABSFdLP()