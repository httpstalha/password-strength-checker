"""Embedded wordlists for offline pattern detection.

Everything here ships with the package: no breach corpus is downloaded and
no password is ever sent anywhere. The lists are deliberately small compared
with real attacker dictionaries, so scores are educational estimates, not a
guarantee (see README limitations).
"""
from __future__ import annotations

# Pakistan-relevant words people commonly build passwords from: country,
# cities, cricket, faith/culture words and common first names.
_PAKISTAN_WORDS = """
pakistan pakistani karachi lahore islamabad rawalpindi faisalabad multan
peshawar quetta hyderabad gujranwala sialkot bahawalpur sargodha abbottabad
mardan mingora larkana sheikhupura jhang sahiwal okara gujrat kasur dera
cricket babar azam shaheen afridi shahid imran khan wasim akram shoaib
lahoreqalandars karachikings peshawarzalmi islamabadunited multansultans
quettaGladiators allah muhammad ahmed ali hassan hussain fatima ayesha
maryam zainab usman umar bilal hamza talha ahmad abdullah ibrahim ismail
yusuf yousaf khadija amina hafsa sana iqra mahnoor noor eman iman islam
muslim quran madina makkah ramadan eid jummah masjid bismillah alhamdulillah
punjab sindh kashmir balochistan khyber gilgit baltistan urdu punjabi
sindhi pashto balochi saraiki biryani nihari haleem samosa pakora chai
lassi roti naan kebab tikka karahi desi pardesi mohabbat dil jan jaan
pyar ishq zindagi khushi gham dost yaar bhai behan ammi abbu baba mama
"""

_COMMON_ENGLISH_PASSWORDS = """
password passw0rd p@ssw0rd letmein welcome admin administrator login guest
user root master dragon monkey football baseball superman batman spiderman
ironman avengers starwars pokemon naruto gaming gamer computer internet
secret private public freedom whatever qwerty qwertyuiop asdfgh zxcvbn
abc123 abcd1234 a1b2c3 iloveyou loveme lovely princess prince queen king
angel angels devil god jesus christ church heaven hell summer winter
spring autumn fall season sunny rainy cloudy happy smile smiling sunshine
moonlight starlight rainbow butterfly flower flowers rose roses tulip
garden forest ocean river mountain valley desert island beach sunset
sunrise morning evening night midnight dream dreams dreamer sleepy tired
coffee chocolate vanilla strawberry banana orange apple mango peach grape
lemon cherry melon kiwi papaya guava litchi apricot walnut almond cashew
peanut butter cheese pizza burger sandwich chicken beef mutton fish
tiger lion elephant zebra giraffe monkey donkey horse camel buffalo
goat sheep chicken duck eagle falcon sparrow pigeon peacock snake cobra
shark whale dolphin turtle rabbit mouse cat dog puppy kitten kitty
black white red blue green yellow purple pink brown grey gray silver
golden diamond crystal pearl ruby emerald sapphire topaz opal jade
school college university student teacher doctor engineer lawyer police
army navy soldier captain major general colonel sergeant officer chief
family mother father sister brother daughter son husband wife baby child
friend friends buddy pal mate partner lover sweetheart darling honey
sweetie cutie beauty beautiful pretty handsome lovely gorgeous charming
music guitar piano violin singer dancer artist painter writer poet
football cricket hockey tennis golf boxing racing driver rider biker
harley yamaha suzuki honda toyota corolla civic mehran cultus alto
samsung iphone android windows linux apple google facebook instagram
twitter youtube whatsapp tiktok snapchat telegram signal messenger
london paris tokyo dubai delhi mumbai dhaka kabul tehran riyadh jeddah
america england france germany italy spain canada australia china japan
india bangladesh afghanistan iran iraq turkey egypt nigeria kenya brazil
mexico russia ukraine poland sweden norway denmark finland ireland
scotland wales britain europe asia africa oceania antarctica arctic
"""

# Numeric / symbolic classics and keyboard-ish strings seen in every leak.
_COMMON_NUMERIC = """
123456 123456789 12345678 12345 1234567 1234567890 123123 111111 123321
654321 666666 7777777 88888888 000000 112233 121212 123654 159357 753951
987654321 87654321 7654321 0123456789 102030 11223344 12344321 111222
123qwe qwe123 qweasd asdzxc zxcvbnm 1q2w3e 1q2w3e4r q1w2e3r4 1234qwer
abcd1234 abc1234 a123456 aa123456 abc123456 p123456 pass123 test123
demo123 admin123 user123 guest123 welcome1 welcome123 hello123
pakistan123 pakistan1 karachi123 lahore123 cricket123 allah123
muhammad123 ahmed123 ali123 hassan123 fatima123 ayesha123
"""

def _words(block: str) -> list[str]:
    return [w.lower() for w in block.split()]

COMMON_PASSWORDS: frozenset[str] = frozenset(
    _words(_PAKISTAN_WORDS) + _words(_COMMON_ENGLISH_PASSWORDS) + _words(_COMMON_NUMERIC)
)

PAKISTAN_WORDS: frozenset[str] = frozenset(_words(_PAKISTAN_WORDS))

# General English dictionary used to spot dictionary words inside a password
# (also the pool the passphrase generator draws from). Concrete, easy to
# picture nouns/verbs work best for memorable passphrases.
_DICTIONARY = """
correct horse battery staple river stone bridge window garden market
harbor lantern meadow thunder velvet copper silver golden marble crystal
breeze canyon desert ember falcon glacier harvest island jungle kettle
ladder magnet needle ocean palace quartz ribbon saddle temple umbrella
valley walnut yellow zephyr anchor beacon cactus dolphin engine feather
guitar hammer ivory jacket koala lemon mirror nectar orchard pencil
quiver rocket sunset turtle urban violet wagon xenon yogurt zipper
apple banana cherry dragon eagle forest grape honey insect jewel kite
lemon mango night olive piano queen rabbit snake tiger uncle violin
whale yarn zebra almond breeze castle donkey elbow fabric goblet helmet
inkwell jacket kernel lagoon mosaic notebook ostrich pebble quill raven
saffron teapot urchin vulture willow yak zealot apricot beacon cedar
dune elm fig grove hazel iris juniper kelp linden maple nutmeg oak
pine quince rowan spruce thorn vine wisteria yew zinnia bamboo clover
daisy elder fern ginger heather indigo jasmine lavender mint nettle
oregano parsley rosemary sage thyme vanilla wasabi yarrow zedoary
amber basalt cobalt dolomite emerald flint granite hematite jade jasper
kyanite lapis malachite obsidian opal peridot quartzite ruby sapphire
topaz turquoise uraninite variscite wolframite xonotlite yooperlite zincite
atlas boreal comet delta eclipse fjord galaxy horizon ion jetstream
kepler lunar meteor nebula orbit pulsar quasar radiant solar tidal
umbra vortex wavelet xray yield zenith aurora borealis corona dusk
emberfall frostbite glow horizonfall icefall jadeite kindle lumina
mistral nimbus onyx prism quiescent rime solstice twilight umbral
vesper wintertide xenial yieldfall zephyrine
baker butcher carpenter doctor engineer farmer gardener hunter jeweler
keeper librarian mason nurse officer painter quilter ranger sailor
tailor umpire vendor weaver xylophonist yeoman zookeeper actor banker
cobbler diver elder fisher grocer herder inspector judge knight lawyer
miner navigator optician porter quarrier roofer shepherd tanner usher
vintner warden xrayman yardman zincworker
bicycle carriage dinghy elevator ferry gondola helicopter iceberg jetski
kayak locomotive motorbike narrowboat omnibus paddleboard quadbike raft
sailboat tram unicycle van wagon xebec yacht zeppelin airship balloon
canoe dirigible electricbus forklift glider hovercraft inflatable
jetboat ketch lifeboat monorail narrowgauge openboat pedalo quayside
rowboat steamboat trolley underground velocipede wheelbarrow xebecs
yawl zeppelins
kitchen bedroom bathroom hallway balcony terrace courtyard veranda porch
attic basement cellar pantry closet wardrobe bookshelf fireplace chimney
staircase doorstep windowsill rooftop gutter drainpipe fencepost gatepost
hedgerow flowerbed vegetablepatch orchardrow vineyardrow wheatfield
ricepaddy cottonfield sugarcane maizecrop barleyfield oatfield ryefield
"""

# Roman Urdu words people commonly build passwords/passphrases from.
_ROMAN_URDU = """
neela peela hara laal kala safed gulabi darwaza khirki baarish kitaab
sitaara chaand suraj hawa paani aag mitti phool bagh darakht parinda
machli ghora bakri billi kutta sher haathi bandar mor kabootar tota
mohabbat zindagi khushi dost yaari safar manzil raasta shehar gaon
ghar bazaar dukaan school daftar khana peena sona jaagna hansna rona
"""

DICTIONARY_WORDS: frozenset[str] = (
    frozenset(_words(_DICTIONARY)) | PAKISTAN_WORDS
    | frozenset(_words(_COMMON_ENGLISH_PASSWORDS)) | frozenset(_words(_ROMAN_URDU))
)

# Words offered by the passphrase generator: concrete and easy to picture.
PASSPHRASE_WORDS: tuple[str, ...] = tuple(sorted(set(_words(_DICTIONARY))))

# Keyboard rows (QWERTY) for walk detection, including the number row.
KEYBOARD_ROWS: tuple[str, ...] = (
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)

# Common leetspeak substitutions, normalised before dictionary matching so
# "p@k1st@n" is still recognised as "pakistan".
LEET_MAP: dict[str, str] = {
    "@": "a", "4": "a", "8": "b", "(": "c", "3": "e", "6": "g",
    "1": "i", "!": "i", "|": "i", "0": "o", "$": "s", "5": "s",
    "7": "t", "+": "t", "2": "z",
}


def leet_normalize(text: str) -> str:
    """Lowercase *text* and fold common leetspeak substitutions to letters."""
    return "".join(LEET_MAP.get(ch, ch) for ch in text.lower())
