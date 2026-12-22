"""Port of github.com/Max-Sum/base32768 (SafeEncoding), as used by rclone crypt.

Characters are grouped into 5-bit blocks; the alphabet is 1028 BMP chars,
sorted, first 4 are "trailing" (padding) blocks, the rest 1024 data blocks.
"""

SAFE_ALPHABET = (
    "ƀɀɠʀҠԀڀڠݠހ߀ကႠᄀᄠᅀᆀᇠሀሠበዠጠᎠᏀᐠᑀᑠᒀᒠᓀᓠᔀᔠᕀᕠᖀᖠᗀᗠᘀᘠᙀᚠᛀកᠠᡀ"
    "ᣀᦀ᧠ᨠᯀᰀᴀ⇠⋀⍀⍠⎀⎠⏀␀─┠╀╠▀■◀◠☀☠♀♠⚀⚠⛀⛠✀✠❀➀➠⠀⠠⡀⡠⢀⢠⣀⣠⤀⤠⥀⥠"
    "⦠⨠⩀⪀⪠⫠⬀⬠⭀ⰀⲀⲠⳀⴀⵀ⺠⻀㇀㐀㐠㑀㑠㒀㒠㓀㓠㔀㔠㕀㕠㖀㖠㗀㗠㘀㘠㙀㙠㚀㚠㛀㛠㜀㜠㝀㝠㞀㞠"
    "㟀㟠㠀㠠㡀㡠㢀㢠㣀㣠㤀㤠㥀㥠㦀㦠㧀㧠㨀㨠㩀㩠㪀㪠㫀㫠㬀㬠㭀㭠㮀㮠㯀㯠㰀㰠㱀㱠㲀㲠㳀㳠㴀㴠㵀㵠㶀㶠"
    "㷀㷠㸀㸠㹀㹠㺀㺠㻀㻠㼀㼠㽀㽠㾀㾠㿀㿠䀀䀠䁀䁠䂀䂠䃀䃠䄀䄠䅀䅠䆀䆠䇀䇠䈀䈠䉀䉠䊀䊠䋀䋠䌀䌠䍀䍠䎀䎠"
    "䏀䏠䐀䐠䑀䑠䒀䒠䓀䓠䔀䔠䕀䕠䖀䖠䗀䗠䘀䘠䙀䙠䚀䚠䛀䛠䜀䜠䝀䝠䞀䞠䟀䟠䠀䠠䡀䡠䢀䢠䣀䣠䤀䤠䥀䥠䦀䦠"
    "䧀䧠䨀䨠䩀䩠䪀䪠䫀䫠䬀䬠䭀䭠䮀䮠䯀䯠䰀䰠䱀䱠䲀䲠䳀䳠䴀䴠䵀䵠䶀䷀䷠一丠乀习亀亠什仠伀传佀你侀侠俀"
    "俠倀倠偀偠傀傠僀僠儀儠兀兠冀冠净几刀删剀剠劀加勀勠匀匠區占厀厠叀叠吀吠呀呠咀咠哀哠唀唠啀啠喀喠嗀"
    "嗠嘀嘠噀噠嚀嚠囀因圀圠址坠垀垠埀埠堀堠塀塠墀墠壀壠夀夠奀奠妀妠姀姠娀娠婀婠媀媠嫀嫠嬀嬠孀孠宀宠寀"
    "寠尀尠局屠岀岠峀峠崀崠嵀嵠嶀嶠巀巠帀帠幀幠庀庠廀廠开张彀彠往徠忀忠怀怠恀恠悀悠惀惠愀愠慀慠憀憠懀"
    "懠戀戠所扠技抠拀拠挀挠捀捠掀掠揀揠搀搠摀摠撀撠擀擠攀攠敀敠斀斠旀无昀映晀晠暀暠曀曠最朠杀杠枀枠柀"
    "柠栀栠桀桠梀梠检棠椀椠楀楠榀榠槀槠樀樠橀橠檀檠櫀櫠欀欠歀歠殀殠毀毠氀氠汀池沀沠泀泠洀洠浀浠涀涠淀"
    "淠渀渠湀湠満溠滀滠漀漠潀潠澀澠激濠瀀瀠灀灠炀炠烀烠焀焠煀煠熀熠燀燠爀爠牀牠犀犠狀狠猀猠獀獠玀玠珀"
    "珠琀琠瑀瑠璀璠瓀瓠甀甠畀畠疀疠痀痠瘀瘠癀癠皀皠盀盠眀眠着睠瞀瞠矀矠砀砠础硠碀碠磀磠礀礠祀祠禀禠秀"
    "秠稀稠穀穠窀窠竀章笀笠筀筠简箠節篠簀簠籀籠粀粠糀糠紀素絀絠綀綠緀締縀縠繀繠纀纠绀绠缀缠罀罠羀羠翀"
    "翠耀耠聀聠肀肠胀胠脀脠腀腠膀膠臀臠舀舠艀艠芀芠苀苠茀茠荀荠莀莠菀菠萀萠葀葠蒀蒠蓀蓠蔀蔠蕀蕠薀薠藀"
    "藠蘀蘠虀虠蚀蚠蛀蛠蜀蜠蝀蝠螀螠蟀蟠蠀蠠血衠袀袠裀裠褀褠襀襠覀覠觀觠言訠詀詠誀誠諀諠謀謠譀譠讀讠诀"
    "诠谀谠豀豠貀負賀賠贀贠赀赠趀趠跀跠踀踠蹀蹠躀躠軀軠輀輠轀轠辀辠迀迠退造遀遠邀邠郀郠鄀鄠酀酠醀醠釀"
    "釠鈀鈠鉀鉠銀銠鋀鋠錀錠鍀鍠鎀鎠鏀鏠鐀鐠鑀鑠钀钠铀铠销锠镀镠門閠闀闠阀阠陀陠隀隠雀雠需霠靀靠鞀鞠韀"
    "韠頀頠顀顠颀颠飀飠餀餠饀饠馀馠駀駠騀騠驀驠骀骠髀髠鬀鬠魀魠鮀鮠鯀鯠鰀鰠鱀鱠鲀鲠鳀鳠鴀鴠鵀鵠鶀鶠鷀"
    "鷠鸀鸠鹀鹠麀麠黀黠鼀鼠齀齠龀龠ꀀꀠꁀꁠꂀꂠꃀꃠꄀꄠꅀꅠꆀꆠꇀꇠꈀꈠꉀꉠꊀꊠꋀꋠꌀꌠꍀꍠꎀꎠꏀꏠꐀ"
    "ꐠꑀꑠ꒠ꔀꔠꕀꕠꖀꖠꗀꗠꙀꚠꛀ꜀꜠ꝀꞀꡀ"
)


class Base32768Error(ValueError):
    pass


class Base32768:
    def __init__(self, alphabet: str):
        enc = sorted(ord(c) for c in alphabet)
        if len(enc) != 1028:
            raise ValueError("base32768 alphabet must have 1028 characters")
        self.splitter = enc[4]
        self.encode_a = enc[4:]
        self.encode_b = enc[:4]
        self.decode_map = {}
        for i, ch in enumerate(self.encode_a):
            self.decode_map[ch >> 5] = i << 5
        for i, ch in enumerate(self.encode_b):
            self.decode_map[ch >> 5] = i << 5

    def _encode15(self, src: int) -> int:
        return self.encode_a[(src & 0x7FFF) >> 5] | (src & 0x1F)

    def _encode7(self, src: int) -> int:
        src &= 0x7F
        return self.encode_b[src >> 5] | (src & 0x1F)

    def _units(self, src: bytes):
        out = []
        left = 0
        leftn = 0
        i = 0
        n = len(src)
        while i < n:
            chunk = (left << (15 - leftn)) & 0x7FFF
            chunk |= (src[i] << (7 - leftn)) & 0x7FFF
            if leftn < 7 and n - i > 1:
                chunk |= src[i + 1] >> (1 + leftn)
                chunk &= 0x7FFF
                left = src[i + 1] & ((1 << (1 + leftn)) - 1)
                leftn += 1
                i += 2
            else:
                chunk |= (1 << (7 - leftn)) - 1
                chunk &= 0x7FFF
                left = 0
                leftn = 0
                i += 1
            out.append(self._encode15(chunk))
        if leftn > 0:
            left = ((left << (7 - leftn)) | ((1 << (7 - leftn)) - 1)) & 0x7F
            out.append(self._encode7(left))
        return out

    def encode(self, src: bytes) -> str:
        return "".join(chr(u) for u in self._units(src))

    # rclone's FileNameEncoding interface names
    def EncodeToString(self, src: bytes) -> str:  # noqa: N802
        return self.encode(src)

    def _decode_units(self, units) -> bytes:
        out = bytearray()
        left = 0
        leftn = 0
        total = len(units)
        for pos, chunk in enumerate(units):
            if chunk < 0 or chunk > 0xFFFF:
                raise Base32768Error("illegal base32768 data at input unit %d" % (pos * 2))
            trailing = chunk < self.splitter
            d = self.decode_map.get(chunk >> 5)
            if d is None:
                raise Base32768Error("illegal base32768 data at input unit %d" % (pos * 2))
            d |= chunk & 0x1F
            if trailing:
                if leftn > 0:
                    out.append(((left << (8 - leftn)) | (d >> (leftn - 1))) & 0xFF)
                return bytes(out)
            if leftn > 0:
                out.append(((left << (8 - leftn)) | (d >> (7 + leftn))) & 0xFF)
                out.append((d >> (leftn - 1)) & 0xFF)
                left = d & ((1 << (leftn - 1)) - 1)
                leftn -= 1
            else:
                out.append((d >> 7) & 0xFF)
                left = d & 0x7F
                leftn = 7
        return bytes(out)

    def decode(self, s: str) -> bytes:
        units = []
        for ch in s:
            if ch in ("\r", "\n"):
                continue
            cp = ord(ch)
            if cp > 0xFFFF:
                cp -= 0x10000
                units.append(0xD800 | (cp >> 10))
                units.append(0xDC00 | (cp & 0x3FF))
            else:
                units.append(cp)
        return self._decode_units(units)

    def DecodeString(self, s: str) -> bytes:  # noqa: N802
        return self.decode(s)


SAFE = Base32768(SAFE_ALPHABET)
