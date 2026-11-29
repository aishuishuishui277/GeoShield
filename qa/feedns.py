import os,sys,socket,struct,fcntl
assert os.stat('/proc/self/ns/net').st_ino != os.stat('/proc/1/ns/net').st_ino
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
 addr=struct.pack('16sH2x4s8x',b'lo:geofeed',socket.AF_INET,socket.inet_aton('1.1.1.1'))
 fcntl.ioctl(sock,0x8916,addr)
os.environ['GEOSHIELD_FEED_REPLAY']='1'
os.execvp(sys.argv[1],sys.argv[1:])
