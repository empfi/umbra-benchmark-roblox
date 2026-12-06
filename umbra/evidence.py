"""Plaintext facts computed without a model: Roblox API names, readable strings, check markers."""

import hashlib
import re


def digest(data):
    return hashlib.sha256(data).hexdigest()


# Constructors are only hints: interpreters often import a fixed set of them for constants.
ROBLOX_TYPES = frozenset("""Instance Vector3 Vector2 CFrame UDim UDim2 Color3 BrickColor Enum TweenInfo Ray Region3
    NumberSequence ColorSequence NumberRange Rect Drawing RaycastParams OverlapParams Font""".split())
ROBLOX_NAMES = frozenset("""Players ReplicatedStorage ReplicatedFirst RunService UserInputService TweenService
    HttpService Workspace Lighting StarterGui StarterPack CoreGui TeleportService MarketplaceService SoundService
    Debris VirtualInputManager VirtualUser ContextActionService GuiService TextChatService PathfindingService
    CollectionService GetService FindFirstChild FindFirstChildOfClass WaitForChild GetChildren GetDescendants
    HttpGet HttpGetAsync LocalPlayer Character Humanoid HumanoidRootPart PlayerGui Backpack Kick RenderStepped
    Heartbeat Stepped InputBegan MouseButton1Click Touched ScreenGui TextLabel TextButton TextBox ImageLabel
    UICorner FireServer InvokeServer OnClientEvent RemoteEvent RemoteFunction""".split())  # reveal program behavior
# Executor globals: a VM handler that loads one by name reveals what the program calls.
EXECUTOR_GLOBALS = frozenset("""identifyexecutor getexecutorname getgenv getrenv getsenv getreg request http_request
    syn fluxus setclipboard getconnections firetouchinterest fireclickdetector fireproximityprompt getrawmetatable
    setrawmetatable setreadonly make_writeable hookmetamethod getnamecallmethod writefile readfile isfile appendfile
    makefolder listfiles gethui getcustomasset queue_on_teleport getsynasset Drawing loadstring cloneref checkcaller
    hookfunction newcclosure islclosure iscclosure getgc getupvalues setupvalue getconstants decompile""".split())
BANNER = re.compile(r"fuscat|protect|generated|discord\.gg|\bobf\b|watermark", re.I)
CHECK_MARKERS = ("getinfo", "traceback", "sethook", "while true do end", "checkcaller", "hookfunction",
                 "islclosure", "iscclosure", "newcclosure", "getgc", "string.dump", "amper", ":%d+:")
_PHRASE = re.compile(r"[A-Za-z][A-Za-z ,.'!?:-]*[A-Za-z.!?]")
_CONSTANT_WRITE = re.compile(rb"(?<!\w)[A-Za-z_]\w*\[[-+()\d\s]+\]\s*=(?!=)")


def readable(text):
    """True for a message-like phrase or URL, the kind of string a program shows or fetches."""
    if BANNER.search(text) or not 6 <= len(text) <= 200:
        return False
    if re.search(r"(https?|rbxassetid)://", text):
        return True
    words = [w for w in re.split(r"[ ,.'!?:-]+", text) if len(w) >= 2]
    return bool(_PHRASE.fullmatch(text)) and len(words) >= 2 and all(re.search("[aeiouyAEIOUY]", w) for w in words)


def plaintext_scan(data):
    """Facts computed without the model: exposed Roblox API names, readable strings, check markers."""
    from .luasrc import tokenize
    tokens = tokenize(data.decode("latin-1"))
    strings = [(start, value) for kind, value, start, _ in tokens if kind == "string"]
    api, constructors = [], []
    for i, (kind, value, start, _) in enumerate(tokens):
        before = tokens[i - 1][1] if i else ""
        after = tokens[i + 1][1] if i + 1 < len(tokens) else ""
        if kind == "name" and value in ROBLOX_TYPES and after in (".", ":") and i + 2 < len(tokens):
            found, name = constructors, value + after + tokens[i + 2][1]
        elif ((kind == "name" and value in ROBLOX_NAMES and before in (".", ":")) or (kind == "string" and value in ROBLOX_NAMES)
              or (kind == "name" and value in EXECUTOR_GLOBALS and before not in (".", ":", "local", "function") and after != "=")):
            found, name = api, value
        else:
            continue
        if name not in found:
            found.append(name)
    hits = []
    for marker in CHECK_MARKERS:
        at = data.find(marker.encode())
        for _ in range(2):
            if at < 0 or len(hits) == 8:
                break
            lo = max(0, at - 200)
            hits.append({"offset": at, "marker": marker, "context_offset": lo,
                         "context": data[lo:at + 200].decode("utf-8", "replace")})
            at = data.find(marker.encode(), at + 1)
    return {
        "id": "scan",
        "roblox_api": api[:40],
        "roblox_constructors": constructors[:40],
        "readable_strings": [{"offset": o, "text": v[:200]} for o, v in strings if readable(v)][:20],
        "check_hits": sorted(hits, key=lambda h: h["offset"]),
        "largest_string_literal": max((len(v) for _, v in strings), default=0),
        "string_literal_bytes": sum(len(v) for _, v in strings),
        "constant_index_writes": len(_CONSTANT_WRITE.findall(data)),
    }, strings

