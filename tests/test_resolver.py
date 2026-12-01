from dns_resolver import response
from dns_resolver import resolver
from dns_resolver.constants import header_flags, response_types

def make_message(authorities: list[response.Record], additional: list[response.Record])-> response.Message:
    header = response.Header(0, header_flags.Flags(), 1, 0, len(authorities), len(additional))
    return response.Message(header=header, questions=[], answers=[], authorities=authorities, additional=additional)

def ns(zone: str, server: str)-> response.Record:
    return response.Record(name=zone, rtype=response_types.TYPE_NS, rclass=1, ttl=300, rdata=server)
def a(name: str, ip: str)-> response.Record:
    return response.Record(name=name, rtype=response_types.TYPE_A, rclass=1, ttl=300, rdata=ip)
def aaaa(name: str, ip: str)-> response.Record:
    return response.Record(name=name, rtype=response_types.TYPE_AAAA, rclass=1, ttl=300, rdata=ip)

def test_second_ns_has_glue():
    message = make_message(
        authorities=[ns("uk", "dns1.nic.uk"), ns("uk", "dns2.nic.uk")],
        additional=[a("dns2.nic.uk", "103.49.80.1")],
    )
    assert resolver.find_next_server(message) == "103.49.80.1"
    
def test_a_glue_type():
    message = make_message(
        authorities=[ns("uk", "dns1.nic.uk"), ns("uk", "dns2.nic.uk")],
        additional=[a("dns2.nic.uk", "103.49.80.1"),aaaa("dns1.nic.uk", "2a01:0618:0400:0000:0000:0000:0000:0001")],
    )

    assert resolver.find_next_server(message) == "103.49.80.1"
    
def test_aaaa_type_returns_none():
    message = make_message(
        authorities=[ns("uk", "dns1.nic.uk"), ns("uk", "dns2.nic.uk")],
        additional=[aaaa("dns1.nic.uk", "2a01:0618:0400:0000:0000:0000:0000:0001")],
    )

    assert resolver.find_next_server(message) is None
    
def test_ns_takes_precedence():
    message = make_message(
        authorities=[ns("uk", "dns1.nic.uk"), ns("uk", "dns2.nic.uk")],
        additional=[a("dns2.nic.uk", "103.49.80.1"), a("dns1.nic.uk", "103.49.80.2")],
    )
    assert resolver.find_next_server(message) == "103.49.80.2"
    
def test_a_exists_but_for_another_name():
    message = make_message(
        authorities=[ns("uk", "dns1.nic.uk"), ns("uk", "dns2.nic.uk")],
        additional=[a("dns3.nic.uk", "103.49.80.1")],
    )
    assert resolver.find_next_server(message) is None
    
def test_empty_additional_doesnt_raise():
    message = make_message(
        authorities=[ns("uk", "dns1.nic.uk"), ns("uk", "dns2.nic.uk")],
        additional=[],
    )
    assert resolver.find_next_server(message) is None
    
def test_soa_is_not_a_referral():
    soa = response.Record(name="google.com", rtype=6, rclass=1, ttl=60, rdata="dns1.nic.uk")
    authorities = [soa]
    additional  = [a("dns1.nic.uk", "213.248.216.1")]
    message = make_message(authorities=authorities, additional=additional)

    assert resolver.find_next_server(message) is None
    