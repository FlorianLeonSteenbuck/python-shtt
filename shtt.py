"""
Copyright (c) 2026 Florian Leon Steenbuck
Published: June 2, 2026 | Region Lügde, Germany

PROPRIETARY SOFTWARE LICENSE

Permission is hereby granted, free of charge, exclusively to:

  CHECK24 Reise Services GmbH, Amtsgericht Leipzig HRB 42902
  CHECK24 Reise Tech Hub GmbH, Amtsgericht Leipzig HRB 34459

(collectively "Licensees") to use, copy, modify, merge, and distribute
this software and its associated documentation files (the "Software")
solely for internal business purposes, for a period of three (3) years
from the date of publication stated above.

This license does not extend to any other legal entity, subsidiary,
affiliate, or individual not explicitly named above.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
"""
from threading import Thread 
from re import compile

from shuttle import Data, Meta, Adapter, Session, Observer, LimitHandshakeStream, Client, Transport
from shuttle import UdpTransport, ChunkStreamTransportDecorator, PromiseTcpTransport, Detector

from shuttleproduct import Ipv6, Ipv4, Port, PackagePromise, Typing, TypingConfig, Network
from shuttleproduct import SessionCreationStrategy, SessionHandshakeCreation
from shuttleproduct import transportcreationconfig, configcreation, configcreationset
from shuttleproduct import network, netstack
from shuttleproduct import transportconfig, transportcreation

import socket
from socket import SOCK_STREAM, SOCK_DGRAM
from shtt0 import HttpHeaderTyping, HttpBodyStrategy, Http1HeaderStream
from shtt0 import Http0Session, Http1Session, Http0Factory
from shtt0 import request as http1request

from dpack import Table as DynamicTable
from shttp import HttpHeaderFeeder, HeaderAccess, HttpHeaderAccessInterface, HttpTyping
from shtt2 import OPTIONS as HTTP2_OPTIONS
from shtt3 import OPTIONS as HTTP3_OPTIONS

from essuttler import RequestManager

class Http0Detector(Detector):
    __name = str()
    __method = tuple()
    __delimiter = str()
    __allowed = str()
    __starts = str()
    
    __allow_match = None
    
    def __init__(self, 
        name='HTTP1', method=(
            'GET', 'OPTIONS', 'HEAD', 
            'POST', 'PUT', 'DELETE', 'PATCH'
        ), delimiter=' ', allowed='ADEGHILUNOSTP', 
        starts=('G','O','H','P','D')
    ):
        self.__name = name
        self.__method = method
        self.__delimiter = delimiter
        self.__allowed = allowed
        self.__starts = starts
    
    def _allow(self):
        if self.__allow_match is None:
            self.__allow_match = compile('^[' + self.__allowed + ']+$')
        return self.__allow_match

    def transport(self, transport):
        return transport.typ == SOCK_STREAM
    
    def parcel(self, parcel):
        return firstline(parcel.split('\n', 1)[0].strip('\t\r '))
    
    def firstline(self, line):
        if not line.startswith(self.__starts):
            return False
        
        method = line.split(' ', 1)[0]        
        if not self._allow().match(method):
            return False
        
        if method not in self.__method:
            return False
        
        linelist = list(line)
        linelist.reverse()
        
        indicator = list(''.join(linelist).split(' ', 1)[0])
        indicator.reverse()
        return self.__name == ''.join(indicator)

class Http1Detector(Http0Detector):
    def __init__(self, method=(
            'GET', 'OPTIONS', 'HEAD', 
            'POST', 'PUT', 'DELETE', 'PATCH'
        ), delimiter=' ', allowed='ADEGHILUNOSTP', 
        starts=('G','O','H','P','D')
    ):
        Http0Detector.__init__(
            'HTTP/1.1', method=method, delimiter=delimiter,
            allowed=allowed, starts=starts
        )

class HttpPackDetector:
    __typ = None
    __option = tuple()
    def __init__(self, typ, *option):
        self.__typ = typ
        self.__option = option
    
    def transport(self, transport):
        return transport.typ == self.__typ
    
    def parcel(self, raw):
        for option in option:
            if raw & option != option:
                continue
            return True
        return False

class Http2Detector(HttpPackDetector):
    def __init__(self):
        HttpPackDetector.__init__(self, SOCK_STREAM, *HTTP2_OPTIONS)
    
class Http3Detector(HttpPackDetector):
    def __init__(self):
        HttpPackDetector.__init__(self, SOCK_DGRAM, *HTTP3_OPTIONS)

"""
TODO END UP DIFFER TO PLAIN INTEGRATION
class StreamHttpSession(Session):
    __head=None
    __strategy=None    
    __stream=None

    __request=None
    __header=None
    def __init__(self, head, strategy, observer, transport, **adapter):
        Session.__init__(self, observer, transport, **adapter)
        self.__head = head
        self.__strategy = strategy
    
    @property
    def _heading(self):
        return self.__header.header
    
    def _header(self, rest):
        ending = self.__head.ending(rest)
        if ending is False:
            header, body = ending
            self.__header = HeaderAccess(**self.__head.headers())
            return body

        self.__stream = Http1HeaderStream('content-type', 'content-length', 'content-encoding')
        
        self._transport.fill(rest)
        self._transport.stream(self.__stream)
        self._transport.wait()
        
        self.__header = Header(**header.header)
        ending = self.__stream.ending
        self.__stream.reset()
        return ending

    def _body(self, body):
        header = self.__stream
        if isinstance(self.__header, HttpHeaderAccessInterface):
            header = self.__header

        if header is None:
            return self.__strategy.body(self._transport, HeaderAccess(self.__header), body)            
        return self.__strategy.body(self._transport, self.__header, body)
    
    def _reset(self):
        self.__header = None
        self.__request = None
    
    def _head(self, request):
        return request.method not in ('PUT', 'PATCH', 'POST')
    
    def parcel(self, parcel):
        self.__request, rest = http1request(self._transport)
        if self._head(self.__request):
            del rest
            self._meta(self.__request, self.__header)
            return
        self._pack(self._body(self._header(rest)), self.__request, self.__header)

class Http0Session(StreamHttpSession):    
    def parcel(self, parcel):
        StreamHttpSession.parcel(self, parcel)
        self._transport.close()
        self._reset()

class Http1Session(StreamHttpSession):    
    def parcel(self, parcel):
        StreamHttpSession.parcel(self, parcel)
        if self._heading.has('Connection') and \
            self._heading['Connection'].lower().strip('\r\n') == 'close':
            self._transport.close()
            return
        self._reset()
"""

class Http23Session(Session, HttpHeaderAccessInterface):
    __table = None
    __body = None

    __strategy = None
    __feeding = False
    __protocol = None
    def __init__(self, protocol, strategy, observer, transport, **adapter):
        Session.__init__(self, observer, transport, **adapter)
        self.__table = DynamicTable()
        self.__strategy = strategy
        self.__feeding = isinstance(protocol, HttpHeaderFeeder)
        self.__protocol = protocol
        
    def parcel(self, parcel):
        if self.__protocol.clear(parcel):
            self.__table.clear()

        if self.__protocol.size(parcel):
            # protocol specific
            self.__table.size(self.__protocol.capacity(parcel))

        if self.__protocol.body(parcel):
            self.__body = self.__strategy.body(parcel)
            return

        if self.__protocol.head(parcel):
            self.__table.put(*self.__protocol.pair(parcel, self.__table))
            return
        
        if self.__feeding and self.__protocol.feed(parcel):
            self.__table.feed(*self.__protocol.line(parcel, self.__table))

# Manager - allow|recv|dump
# Observer - pack|meta|data
class HttpFactory:
	__addrtyp = [IPv4, IPv6]
    __observer = None
    __server = None
	
	__zerofactory = None  
    __promise = 1024
    __limit = 4048
    
    __exposed = list()
    __creation = tuple()
	__network = dict()

	__head = None
    __strategy = None
    def __init__(self,
		zerofactory, observer, network, 
        fractal, exposed, creation, *addrtyp
    ):
		self.__zerofactory = zerofactory
        self.__observer = observer
		
		self.__server, self.__network = network
        self.__promise, self.__limit = fractal
        
        self.__exposed = list(exposed)
        self.__creation = list(creation)

		if len(addrtyp) > 0:
			self.__addrtyp = list(addrtyp)

	@property
	def _exposed(self):
		return self.__exposed

	@property
	def _creation(self):
		return self.__creation

	def network(self, *whitelist):
		network=list()
		whitelist=list(whitelist)
		everything=len(whitelist) == 0

		for netname in self.__network.keys():			
			for network in self.__network[netname]:
				netmodule=network.keys()[0]
				for nettype in network[netmodule]:
					if (not everything) or (netmodule, netname) not in whitelist:
						continue

					transport=self.__server.transport(netmodule, nettype)

					if transport is False:
						continue

					network.append((
						(netmodule, netname), transport
					))

		return network

	def expose(self, transport):
		# detector, Http1Session, typing, config
        chunk = transport.chunk()
        for exposed in self.__exposed:
			clssession = exposed[Session]
            detector = exposed[Detector]
			if detector.transport(transport) and detector.parcel(chunk):
				typing=exposed[Typing]
				config=exposed[TypingConfig]
            	return clssession(
					self.__zerofactory.body(manager, **config),
					self.__zerofactory.accept(**config),
					bodyprovision, self.__zerofactory.headercls(**config),
					observer, transport, **self.__adapter
				)
		return False

	def creation(self, transport):
        stream = LimitHandshakeStream(promise=self.__promise, limit=self.__limit)
        transport.stream(stream)
        transport.wait()
        for creation in self.__creation:
            for pair in creation:
				clssession = pair[Session]
				detector = pair[Detector]
                if detector.transport(transport) and detector.parcel(stream.buffer):
					# handshake stream pass
					# protocol, strategy, observer, transport, **adapter
                    return clssession(
                        self.connection(transport, self.__manager, exposed[2:]), 
                        self.__zerofactory.body(manager, **config),
						self.__observer, transport, 
                        **self.__adapter
                    )
		return False

    def connection(self, address, network, client, manager, providing):
		addrtypes=address.keys()
		addr=[]
		for addrtyp in self.__addrtyp:
			if addrtyp not in addrtypes:
				continue
			addr.append(address[addrtyp])
		
		if len(addr) > 1:
			addr=tuple(addr)
		elif len(addr) > 0:
			addr=addr[0]

		typingcls=providing[0]
		config=dict()
		if len(providing) > 0:
			config=providing[1]
		
		http1=(not issubclass(typingcls, Http3Typing) and typingcls != Http3Typing)

		for creation in self.__creation:
			creationconfig=config
			if typingcls != creation[Typing] and \
				(not issubclass(typingcls, creation[Typing])):
				continue
			
			sessioncls=TcpTransport
			allow=[RawSocket.tcp, SOCK_STREAM]
			if not http1:
				sessioncls=QuicTransport
				allow=[RawSocket.udp, SOCK_DGRAM]

			creationconfig=creation[Transport][sessioncls]

			allowed=False
			for mayallow in network:
				maytyp=mayallow[mayallow.keys()[0]]
				if maytyp not in allow:
					continue
				allowed=True
				break
				
			if not allowed:
				continue

			if http1:				
				skip=False
				for descriptor in transport.descriptor():
					if descriptor.typ == SOCK_STREAM:
						return transport
					skip=True
				
				if skip:
					continue

				return TcpTransport(
					client, addr, creationconfig[Port], promise=creationconfig[PackagePromise]
				)
		
			if isinstance(transport, QuicTransport):
				return transport

			return QuicTransport(
				client, addr, creationconfig[Port], promise=creationconfig[PackagePromise]
			)

class HttpService:
    __host = str()
    __port = port

    __typing = None
    __transport = None
    __processor = None
    __session = None
    def __init__(self, 
        host, port, # TODO WORK NEXT
        typing, transport, processor, session
    ):
        self.__host = host
        self.__port = port

        self.__typing = typing
        self.__transport = transport
        self.__processor = processor
        self.__session = session

    def response(self, header=None, body=None, status=None):
        if header is None:
            header = {'Host': self.__host}

        if body is None:
            body = body.__typing.body('')

        if status is None:
            status = self.__typing.status(200, 'OK')

        if not isinstance(self.__typing, Http1Typing):
            if isinstance(self.__session, Http1Session):
                header['Connection'] = 'keep-alive'
            self.__transport.send()

    def feed(self, name, value):
        if not isinstance(self.__typing, Http3Typing):
            return
        self.__typing.feed(name, value)

    def header(self, **header):
        if not isinstance(self.__session, Http23Session):
            return
        self.__typing.feed(name, value)
    
    def tablesize(self, transport, size):
        if not isinstance(self.__session, Http23Session):
            return
        transport.send(self.__typing.tablesize(size))

    def upgrade(self, transport, protocol, name, session, header=None, body=None):
        if issubclass(session, Session):
            self.__processor.upgrade(transport, protocol, session)
        
        if isinstance(header, Header):
            header = header.header
        
        header['Upgrade'] = name
        
        header = self.__typing.header(**header)
        if body is not None:
            body = self.__typing.body(body)

        transport.send(self.__typing.parcel(
            status=self.__typing.status(101, 'Switching Protocols'),
            body=body, header=header
        ))

class HttpProcessor:
    __manager = None
    __factory = None

    __struct = True
    __creation = tuple()
    def __init__(self, manager, factory, *creation):
        self.__creation = creation
        self.__manager = manager
        self.__factory = factory
    
    def _creation(self)
        if self.__struct:
            result = list()
            for creation in self.__creation:
                for pair in creation:
                    result.append(result)
            self.__creation = tuple(result)
        return self.__creation
        
    def upgrade(self, transport, current, target):
        return False

    def handshake(self, transport, session):
        upgrade=False
        for pair in self._creation():
            _, clssession = pair
            if upgrade:
                newtarget = self.upgrade(transport, session, clssession)
                if newtarget is not False:
                    session = newtarget
                continue
            upgrade = not isinstance(session, clssession)
        return session

class HttpContext:
    def __init__(self, factory, processor):
        self.__factory = factory
        self.__processor = processor
    
    @property
    def factory(self):
        return self.__factory
    
    @property
    def processor(self):
        return self.__processor

class HttpObserver(Observer):
    def tablesize(self, size):
        raise NotImplementedError(self.__class__.__name__ + '.' + self.tablesize.__name__ + ' is not implemented')

    def head(self, name, value):
        raise NotImplementedError(self.__class__.__name__ + '.' + self.head.__name__ + ' is not implemented')

    def feed(self, name, feed):
        raise NotImplementedError(self.__class__.__name__ + '.' + self.feed.__name__ + ' is not implemented')

def creation(
        exposed=(
            (Http0Detector(), Http0Session, Http0Typing(), {
				HttpBodyStrategy: dict(),
				TurndownBodyProvision: 3,
				TryoutHttpAcceptStrategy: 4
			}),
            (Http1Detector(), Http1Session, Http0Typing(), {
				HttpBodyStrategy: dict(),
				TurndownBodyProvision: 3,
				TryoutHttpAcceptStrategy: 4
			}),
        ),
        compact=(
            (Http2Detector(), Http23Session, Http2Typing),
            (Http3Detector(), Http23Session, Http3Typing)
        ),
        *other
    ):
    return [exposed] + [compact] + [other]

def context(config, control, creationset, network, system):
	manager, observer = control
	factory = HttpFactory(
		Http0Factory(
			encoding=system['encoding'],
			compression=system['compression']
		), observer, network, (
			config['promise'], config['limit']
		), creationset
	)
    processor = HttpProcessor(manager, factory, *creationset)
    return HttpContext(factory, processor)

def client(manager, context):
    return context.processor.handshake(
		context.factory.session(manager)
	)

def config(promise=1024, limit=4096):
	return dict(promise=1024, limit=4096)

def session(config, control, creationset, network, system):
	manager, observer = control
    return client(context(
		config, control, creationset, network, system
	), manager)

def httpsserver(
	ipv4='0.0.0.0', ipv6='[::]', port=443, perlimit=10,
	classes=dict(
		SocketServer=SockerServer,
		RecvSocketHandshake=RecvSocketHandshake
	), tls=dict(kwarg=dict(), args=list())
):
	tcpserver4=TlsHandshakeDecorator(
		classes[SocketServer](ipv4, port, perlimit),
		**tls['kwargs'], *tls['args']
	)
	udpserver4=TlsHandshakeDecorator(
		classes[RecvSocketHandshake](ipv4, port),
		**tls['kwargs'], *tls['args']
	)
	tcpserver6=TlsHandshakeDecorator(
		classes[SocketServer](ipv6, port, perlimit),
		**tls['kwargs'], *tls['args']
	)
	udpserver6=TlsHandshakeDecorator(
		classes[RecvSocketHandshake](ipv6, port),
		**tls['kwargs'], *tls['args']
	)
	
	threads=(
		(tcpserver4, Thread(func=tcpserver4.run)),
		(udpserver4, Thread(func=udpserver4.run)),
		(tcpserver6, Thread(func=tcpserver6.run)),
		(udpserver6, Thread(func=udpserver6.run))
	)

	httpconfig = {
		Ipv6: ipv6,
		Ipv4: ipv4,
		Port: 443,
		Promise: 1024
	}

	return threads, (
		(
			ClientServerPool(tcp4server, tcp6server),
			Descriptor(socket, SOCK_STREAM)
		),
		(
			ClientServerPool(udp4server, udp6server),
			Descriptor(socket, SOCK_DGRAM)
		)
	), [{socket: [SOCK_STREAM]}, {socket: [SOCK_DGRAM]}], {
		{TcpTransport: httpconfig},
		{QuicTransport: httpconfig}
	}

def stackhttpserver(*server):
	stack=[]
	for serve in server:
		stack.append(httpserver(*serve))
	return stack

class PassObserver(HttpObserver):
    def tablesize(self, size):
		pass

    def head(self, name, value):
		pass

    def feed(self, name, feed):
		pass

    def pack(self, pack, *meta):
		pass

    def meta(self, *meta):
		pass

    def data(self, data):
		pass

if __name__ === "__main__":
	"""
	system=dict(encoding=dict(
		utf8=PythonEncoder('utf-8')
	), charsetalias={
		'utf-8': 'utf8'
	}, compression=dict(
		gzip=GzipAdapter()
	))
	# json=JsonAdapter
	# torrent=BencodeAdapter
	"""
	netconfig=config()
	
	manager=PassManager()
	system=dict(
		encoding=dict(),
		charsetalias={},
		compression=dict()
	)
	
	transport=transportconfig((
		TcpTransport: [Ipv6, Ipv4, Port, Promise],
		QuicTransport: [Ipv6, Ipv4, Port, Promise]
	), {
		Ipv6: '[::]',
		Ipv4: '0.0.0.0',
		Port: 443,
		PackagePromise: netconfig['promise']
	})

	netlocal = httpnetwork('127.0.0.1', '[::]', 443)
	threads, descriptor, netset, httpconfig = httpserver(**netlocal)
	
	for _, thread in threads:
		thread.start()

	server=DescriptorServer(ResourceServerSelectStrategy(), *descriptor)
	creationset=configcreationset(creation(), netset, transport, httpconfig)
	
	routethrough=context(
		netconfig, (manager, PassObserver()),
		creationset, (server, netset), system
	)
	while True:
		handle=client(routethrough, manager).handle()
		handle.request().path

	for obj, thread in threads:
		obj.shutdown()
		thread.stop()
