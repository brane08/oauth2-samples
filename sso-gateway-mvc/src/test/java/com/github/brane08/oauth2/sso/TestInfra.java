package com.github.brane08.oauth2.sso;

import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoClients;
import de.bwaldvogel.mongo.MongoServer;
import de.bwaldvogel.mongo.backend.memory.MemoryBackend;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

/**
 * Replaces the external MongoDB (sessions, authorized clients) with an in-memory
 * mongo-java-server that speaks the real wire protocol.
 */
@TestConfiguration
public class TestInfra {

    @Bean(destroyMethod = "shutdownNow")
    MongoServer mongoServer() {
        MongoServer server = new MongoServer(new MemoryBackend());
        server.bind("127.0.0.1", 0);
        return server;
    }

    @Bean
    @Primary
    MongoClient testMongoClient(MongoServer mongoServer) {
        return MongoClients.create(mongoServer.getConnectionString());
    }
}
