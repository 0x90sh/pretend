from pretend import session

s = session()
place = "check+0x2d"
m = s.at("start")
for i in range(16):
    m = m.each(f"input[{i}]", range(32, 127)).until(place, hit=i + 1).where("al==[r12+rbx]").only().start()
a = m.run()
print(a.text.splitlines()[0])
print("input =", a["printed"].strip(), repr(m.value("input[0]")), bytes(m.value(f"input[{i}]") for i in range(16)))
