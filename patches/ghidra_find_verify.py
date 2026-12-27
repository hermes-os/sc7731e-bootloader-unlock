# Ghidra post-script (Jython) : trouve les fonctions de verification
# et les decompile. Cible : chemin de verif des partitions securisees.
# @category Analysis

from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

fm = currentProgram.getFunctionManager()
st = currentProgram.getSymbolTable()
listing = currentProgram.getListing()
mem = currentProgram.getMemory()

TARGET_STRINGS = [
    "sign_verify FAILED", "sign_verify pass", "signature is wrong",
    "secure_vboot_verify", "secure_load_partition", "secure_verify",
    "secure_check", "verify_img", "verify_cert",
    "trustos", "sml", "vbmeta",
]

def find_string_addrs(text):
    res = []
    found = currentProgram.getListing().getDefinedData(True)
    # fallback: scan memory for the ascii bytes
    return res

# Rechercher les donnees string definies qui contiennent le texte
data_it = listing.getDefinedData(True)
str_hits = {}  # text -> list of addrs
all_strings = []
for data in data_it:
    try:
        if data.hasStringValue():
            v = data.getValue()
            s = str(v)
            all_strings.append((data.getAddress(), s))
    except:
        pass

print("=== Nombre de strings definies: %d ===" % len(all_strings))

def refs_to_addr(addr):
    out = []
    ref_it = getReferencesTo(addr)
    for r in ref_it:
        out.append(r.getFromAddress())
    return out

def func_at(addr):
    f = fm.getFunctionContaining(addr)
    return f

# Decompileur
decomp = DecompInterface()
decomp.openProgram(currentProgram)
monitor = ConsoleTaskMonitor()

printed_funcs = set()

def decompile_func(f):
    key = f.getEntryPoint().toString()
    if key in printed_funcs:
        return
    printed_funcs.add(key)
    print("\n########## FUNC %s @ %s ##########" % (f.getName(), key))
    try:
        res = decomp.decompileFunction(f, 60, monitor)
        if res and res.getDecompiledFunction():
            print(res.getDecompiledFunction().getC())
        else:
            print("(decompilation echouee)")
    except Exception as e:
        print("(erreur decomp: %s)" % e)

for addr, s in all_strings:
    for t in TARGET_STRINGS:
        if t in s:
            refs = refs_to_addr(addr)
            funcs = set()
            for r in refs:
                f = func_at(r)
                if f: funcs.add(f)
            print("\nSTRING %r @ %s  -> %d refs, funcs: %s" % (
                s[:40], addr, len(refs), [str(f.getEntryPoint()) for f in funcs]))
            for f in funcs:
                decompile_func(f)
            break

print("\n=== FIN ===")
