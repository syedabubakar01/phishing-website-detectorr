import whois

w = whois.whois("google.com")

print(type(w))
print("\nALL KEYS:\n")

for key in w.keys():
    print(key, ":", w[key])