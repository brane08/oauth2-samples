package com.github.brane08.oauth2.sso.config;

import com.mongodb.*;
import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoClients;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.mongodb.spring.session.config.annotation.web.http.EnableMongoHttpSession;

import java.util.concurrent.TimeUnit;

@Configuration
@EnableMongoHttpSession(maxInactiveIntervalInSeconds = 3600)
public class MongoSessionConfig {

    static final String DEFAULT_URI = "mongodb://prore:password@localhost:27017/gateway?authSource=admin";

    @Bean
    public MongoClient mongoClient(@Value("${spring.mongodb.uri:" + DEFAULT_URI + "}") String uri) {
        ConnectionString connString = new ConnectionString(uri);
        MongoClientSettings settings = MongoClientSettings.builder()
                .applyConnectionString(connString)
                .applyToConnectionPoolSettings(builder ->
                        builder.maxSize(50).minSize(10))  // Pool: max/min connections
                .applyToSocketSettings(builder ->
                        builder.connectTimeout(30_000, TimeUnit.MILLISECONDS)  // Connect timeout
                                .readTimeout(120_000, TimeUnit.MILLISECONDS))  // Socket timeout
                .retryWrites(true)  // Retry writes
                .readConcern(ReadConcern.MAJORITY)
                .readPreference(ReadPreference.primary())
                .writeConcern(WriteConcern.MAJORITY.withJournal(true))
                .build();
        return MongoClients.create(settings);
    }

    @Bean
    public MongoTemplate mongoTemplate(MongoClient mongoClient,
                                       @Value("${spring.mongodb.uri:" + DEFAULT_URI + "}") String uri) {
        String database = new ConnectionString(uri).getDatabase();
        return new MongoTemplate(mongoClient, database != null ? database : "gateway");
    }
}
