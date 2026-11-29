import socket,fcntl,struct,os,sys
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
 arg=struct.pack('16sH22x',b'lo',0)
 flags=struct.unpack('16sH22x',fcntl.ioctl(s,0x8913,arg))[1]
 fcntl.ioctl(s,0x8914,struct.pack('16sH22x',b'lo',flags|1))
os.execvp(sys.argv[1],sys.argv[1:])
