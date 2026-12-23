package com.networkanalyzer;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class NetworkTrafficAnalyzerApplication {

    public static void main(String[] args) {
        SpringApplication.run(
                NetworkTrafficAnalyzerApplication.class,
                args
        );
    }
}