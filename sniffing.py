from socket  import * 
import os,sys,struct,ipaddress
from ctypes import *
class L2(BigEndianStructure):
  MAC_TYPE=c_ubyte*6
  _fields_=[
   ('dest',MAC_TYPE),
   ('src',MAC_TYPE),
   ('type',c_ushort),
  ]
  def __new__(cls,frame):
    return cls.from_buffer_copy(frame)
  def __init__(self,frame):
    self.smac=':'.join(f'{c:02X}' for c in list(self.dest))
    self.dmac=':'.join(f'{c:02X}' for c in list(self.src))

class ICMP(BigEndianStructure):
  _fields_=[
    ('type',c_ubyte),
    ('code',c_ubyte),
    ('checksum',c_ushort),
    ('unused',c_ushort),
    ('next_hop',c_ushort)
  ]
  def __new__(cls,icmp):
    return cls.from_buffer_copy(icmp)
  def __init__(self, icmp):
    pass

class L3(BigEndianStructure):
  _fields_=[
   ('Version',c_ubyte,4),
   ('IHL',c_ubyte,4),
   ('ToS',c_ubyte,8),
   ('Length',c_uint16,16),
   ('Id',c_uint16,16),
   ('Flags',c_uint16,3),
   ('Offset',c_uint16,13),
   ('TTL',c_ubyte,8),
   ('Proto',c_ubyte,8),
   ('Checksum',c_uint16,16),
   ('src',c_uint32,32),
   ('dst',c_uint32,32)
  ]
  def __new__(cls,packet):
    return cls.from_buffer_copy(packet)
  
  def __init__(self,packet):
   self.saddr=inet_ntoa(struct.pack('!I',self.src))
   self.daddr=inet_ntoa(struct.pack('!I',self.dst))
   if self.Proto==1:
     self.protocol='ICMP'
   elif self.Proto==6:
     self.protocol='TCP'
   elif self.Proto==17:
     self.protocol='UDP'

     
class UDP():
  pass   

class TCP(BigEndianStructure):
  _fields_=[
    ('sport',c_uint16,16),
    ('dport',c_uint16,16),
    ('syn',c_uint32,32),
    ('ack',c_uint32,32),
    ('hlen',c_uint,4),
    ('padding',c_uint,4),
    ('CWR',c_ubyte,1),
    ('ECE',c_ubyte,1),
    ('URG',c_ubyte,1),
    ('ACK',c_ubyte,1),
    ('PSH',c_ubyte,1),
    ('RST',c_ubyte,1),
    ('SYN',c_ubyte,1),
    ('FIN',c_ubyte,1),
    ('win_size',c_uint16,16),
    ('checksum',c_uint16,16),
    ('urg_pointer',c_uint16,16)
  ]
  def __new__(cls,segment):
    return cls.from_buffer_copy(segment)
  def __init__(self,segment):
    pass

class Sniff():
  def __init__(self):
   self.sniffer=socket(AF_PACKET,SOCK_RAW,htons(ETHERTYPE_IP))
   self.sniffer.bind(('wlan0',0))
   self.captured=list()
  def capture(self):
    while True:
        sk_buff=self.sniffer.recv(65000)
        pack=dict()
        pack['l2']=L2(sk_buff[0:14])
        pack['l3']=L3(sk_buff[14:])
        paylod_offset=pack['l3'].IHL*4

        if pack['l3'].protocol=='TCP':
         pack['l4']=TCP(sk_buff[paylod_offset:])
        elif pack['l3'].protocol=='UDP':
        #  pack['l4']=UDP(sk_buff[paylod_offset:])
          pass  
        elif pack['l3'].protocol=='ICMP':
         pack['l4']=ICMP(sk_buff[paylod_offset:paylod_offset+8]) 
         print(f"ICMP {'Destination unreachable' if pack['l4'].type==3 else ''} HOST:{pack['l3'].saddr}")
         pass 
       
  
  def format(self,pack):
   #implement here extraction.
   pass
  
  def dump(self,packet): 
   fin=self.format(packet)
   #dispaly down
   pass
  
sniffer=Sniff()
sniffer.capture()