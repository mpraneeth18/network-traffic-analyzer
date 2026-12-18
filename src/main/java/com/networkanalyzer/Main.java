package com.networkanalyzer;

public class Main {

    public static void main(String[] args) {

        PcapFileReader reader = new PcapFileReader();

        try {
            reader.readHeader("samples/http (2).cap");
        } catch (Exception e) {
            System.out.println("Error: " + e.getMessage());
        }
    }
}
