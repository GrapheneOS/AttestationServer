package app.attestation.server;

import app.attestation.server.sqlite.SQLiteConnection;
import com.sun.net.httpserver.Authenticator;
import com.sun.net.httpserver.Filter;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpContext;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpPrincipal;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.security.cert.Certificate;
import java.util.List;
import java.util.Map;

import static app.attestation.server.TestDatabases.account;
import static app.attestation.server.TestDatabases.device;
import static app.attestation.server.TestDatabases.insert;
import static app.attestation.server.TestDatabases.queryLong;
import static org.junit.jupiter.api.Assertions.assertEquals;

class VerifyHandlerTest {
    @TempDir
    Path dir;

    private SQLiteConnection conn;

    @BeforeEach
    void open() throws Exception {
        conn = TestDatabases.attestation(dir);
        setLocalAttestationConn(conn);
    }

    @AfterEach
    void close() throws Exception {
        setLocalAttestationConn(null);
        conn.close();
    }

    @SuppressWarnings("unchecked")
    private static void setLocalAttestationConn(final SQLiteConnection connection) throws Exception {
        final Field field = AttestationServer.class.getDeclaredField("localAttestationConn");
        field.setAccessible(true);
        ((ThreadLocal<SQLiteConnection>) field.get(null)).set(connection);
    }

    private static byte[] serializedAttestation() throws Exception {
        final Certificate[] chain = TestDatabases.chain();
        final byte[] compressedChain =
                AttestationProtocol.encodeChain(AttestationProtocol.DEFLATE_DICTIONARY_5, chain);
        final ByteBuffer buffer = ByteBuffer.allocate(1 + 2 + compressedChain.length + 32 + 4 + 4 + 3);
        buffer.put(AttestationProtocol.PROTOCOL_VERSION);
        buffer.putShort((short) compressedChain.length);
        buffer.put(compressedChain);
        // A fingerprint that doesn't match the chain's leaf certificate, so it's treated as paired
        buffer.put(new byte[32]);
        buffer.putInt(0);
        buffer.putInt(-1);
        buffer.put((byte) -1);
        buffer.put((byte) -1);
        buffer.put((byte) -1);
        return buffer.array();
    }

    private static int post(final String authorization, final byte[] body) throws Exception {
        final Headers requestHeaders = new Headers();
        requestHeaders.add("Authorization", authorization);
        final Headers responseHeaders = new Headers();
        final ByteArrayOutputStream responseBody = new ByteArrayOutputStream();
        final HttpContext context = new FakeHttpContext();
        final int[] responseCode = new int[1];
        final HttpExchange exchange = new HttpExchange() {
            @Override
            public URI getRequestURI() {
                return URI.create("/auditor/verify");
            }

            @Override
            public String getRequestMethod() {
                return "POST";
            }

            @Override
            public Headers getRequestHeaders() {
                return requestHeaders;
            }

            @Override
            public Headers getResponseHeaders() {
                return responseHeaders;
            }

            @Override
            public HttpContext getHttpContext() {
                return context;
            }

            @Override
            public void close() {}

            @Override
            public InputStream getRequestBody() {
                return new ByteArrayInputStream(body);
            }

            @Override
            public OutputStream getResponseBody() {
                return responseBody;
            }

            @Override
            public void sendResponseHeaders(final int rCode, final long responseLength) {
                responseCode[0] = rCode;
            }

            @Override
            public InetSocketAddress getRemoteAddress() {
                return null;
            }

            @Override
            public int getResponseCode() {
                return responseCode[0];
            }

            @Override
            public InetSocketAddress getLocalAddress() {
                return null;
            }

            @Override
            public String getProtocol() {
                return "HTTP/1.1";
            }

            @Override
            public Object getAttribute(final String name) {
                return null;
            }

            @Override
            public void setAttribute(final String name, final Object value) {}

            @Override
            public void setStreams(final InputStream i, final OutputStream o) {}

            @Override
            public HttpPrincipal getPrincipal() {
                return null;
            }
        };
        final var constructor = Class.forName(
                AttestationServer.class.getName() + "$VerifyHandler").getDeclaredConstructor();
        constructor.setAccessible(true);
        final HttpHandler handler = (HttpHandler) constructor.newInstance();
        handler.handle(exchange);
        return responseCode[0];
    }

    private static final class FakeHttpContext extends HttpContext {
        @Override
        public String getPath() {
            return "/auditor/verify";
        }

        @Override
        public HttpHandler getHandler() {
            return null;
        }

        @Override
        public void setHandler(final HttpHandler handler) {}

        @Override
        public HttpServer getServer() {
            return null;
        }

        @Override
        public Map<String, Object> getAttributes() {
            return Map.of();
        }

        @Override
        public List<Filter> getFilters() {
            return List.of();
        }

        @Override
        public Authenticator setAuthenticator(final Authenticator authenticator) {
            return null;
        }

        @Override
        public Authenticator getAuthenticator() {
            return null;
        }
    }

    @Test
    void missingAccountReturns404() throws Exception {
        assertEquals(404, post("Auditor 1", new byte[0]));
    }

    @Test
    void missingPairingDataReturns409() throws Exception {
        final long alice = insert(conn, "Accounts", account("Alice", 1_000));

        assertEquals(409, post("Auditor " + alice, serializedAttestation()));
        assertEquals(0, queryLong(conn, "SELECT count(*) FROM Devices"));
    }

    @Test
    void pairingDataForAnotherAccountReturns409() throws Exception {
        final long alice = insert(conn, "Accounts", account("Alice", 1_000));
        final long bob = insert(conn, "Accounts", account("Bob", 1_000));
        insert(conn, "Devices", device(new byte[32], bob, 3_000));

        assertEquals(409, post("Auditor " + alice, serializedAttestation()));
    }
}
