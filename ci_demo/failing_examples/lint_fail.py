import os, sys
def Check(pw):
    x = 0
    if len(pw) > 12: x = x + 1
    unused = os.getcwd()
    if pw.lower() != pw:
        x+=1
    return x
print(Check(sys.argv[1]))
