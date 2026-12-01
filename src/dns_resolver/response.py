from dataclasses import dataclass
from dns_resolver.constants import header_flags, response_types
import struct

@dataclass
class Header:
    query_id: int
    flags: header_flags.Flags
    qdcount: int
    ancount: int
    nscount: int
    arcount: int
@dataclass
class Question:
    name: str    
    qtype: int
    qclass: int
@dataclass
class Record:
    name: str    
    rtype: int
    rclass: int
    ttl: int
    rdata: str | bytes 
@dataclass
class Message:
    header: Header    
    questions: list[Question]
    answers: list[Record]
    authorities: list[Record]
    additional: list[Record]

def parse_response(response: bytes)-> Message:    
    parsed_header, offset = parse_header(response)
    
    res_questions=[]
    for _ in range(parsed_header.qdcount):
        question, offset = parse_name(response, offset)
        (res_type, res_class), offset = parse_type_and_class(response, offset)
        res_questions.append(Question(name=question, qtype=res_type, qclass=res_class))
        
    res_records, offset = parse_records(response, offset, parsed_header.ancount)
    res_authority, offset = parse_records(response, offset, parsed_header.nscount)
    res_additional, offset = parse_records(response, offset, parsed_header.arcount)

    message = Message(
        header = parsed_header,
        questions = res_questions,
        answers = res_records,
        authorities= res_authority,
        additional= res_additional
    )
    
    return message
    
def parse_header(response: bytes, offset: int = 12)-> tuple[Header, int]:
    if len(response) < 12:
        raise ValueError('Response too short for parsing!')
    (query_id, flags, qdcount, ancount, nscount, arcount) = struct.unpack(">HHHHHH", response[:offset])
    parsed_flags = parse_flags(flags)
    return Header(query_id, parsed_flags, qdcount, ancount, nscount, arcount), offset
        
def parse_flags(flags: int)-> header_flags.Flags:

    return_flags = header_flags.Flags()
    
    for name, (width, shift) in header_flags.FLAG_SPECS.items():
        mask = (1 << width) - 1
        value = (flags >> shift) & mask
        setattr(return_flags, name, value)

    return return_flags

def parse_name(response: bytes, offset: int)-> tuple[str, int]:    
    labels = []
    
    validate_response_offset(response, offset)

    while(True):
        if((response[offset] & 0b11000000) == 0b11000000):
            validate_response_offset(response, offset + 1)
            pointer = ((response[offset] & 0b00111111) << 8) | response[offset + 1]
            rest, _ = parse_name(response,pointer)
            labels.append(rest)
            offset += 2
            break
        label_length = response[offset]
        offset += 1
        if label_length == 0:
            break
        validate_response_offset(response, label_length+offset)
        labels.append(response[offset:(label_length+offset)].decode('ascii'))
        offset += label_length
        
    return ".".join(labels), offset   

def parse_type_and_class(response: bytes, offset: int)-> tuple[tuple[int,int], int]: 
    return struct.unpack(">HH", response[offset:(offset + 4)]), (offset + 4)
       
def parse_record(response: bytes, offset: int)-> tuple[Record, int]:
    name, offset = parse_name(response, offset)
    (res_type, res_class), offset = parse_type_and_class(response, offset)
    
    ttl = struct.unpack(">I",response[offset:(offset+4)])[0]
    offset += 4

    rdlength = struct.unpack(">H",response[offset:(offset+2)])[0]
    offset += 2
    
    match res_type:
        case response_types.TYPE_A: #A (IPv4 address)
            rdata = ".".join(str(b) for b in response[offset:(offset+rdlength)])
        case response_types.TYPE_NS | response_types.TYPE_CNAME: #NS & CNAME
            rdata, _ = parse_name(response, offset)
        case response_types.TYPE_AAAA: #AAAA (IPv6 address)
            rdata = ":".join(f"{b:04x}" for b in struct.unpack(">8H", response[offset:(offset+rdlength)]))
        case _:
            rdata = response[offset:(offset + rdlength)]
    
    offset += rdlength
    return Record(name = name, rtype= res_type, rclass=res_class, ttl=ttl, rdata=rdata), offset
     
def validate_response_offset(response: bytes, offset: int)-> None:
    if(len(response) <= offset):
        raise ValueError('Invalid response formed!')
    
def parse_records(response: bytes, offset:int , count:int )-> tuple[list[Record], int]:
    res_records=[]
    for _ in range(count):
        record, offset = parse_record(response, offset)
        res_records.append(record)
        
    return res_records, offset