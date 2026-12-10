//package com.assignment1;

import java.io.*;
import java.net.*;
import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import java.nio.file.*;
import java.util.*;

public class Server {

    public static void main(String[] args) {
        if (args.length != 1) {
            System.out.println("Usage: java Server <port>");
            return;
        }
        int port = Integer.parseInt(args[0]);

        try (ServerSocket serverSocket = new ServerSocket(port)) {
            System.out.println("Server is listening on port " + port);
            while (true) {
                Socket socket = serverSocket.accept();
                System.out.println("New client connected");
                new ClientHandler(socket).start();
            }
        } catch (IOException ex) {
            System.out.println("Server exception: " + ex.getMessage());
            ex.printStackTrace();
        }
    }
}

class ClientHandler extends Thread {
    private static final int AES_KEY_SIZE = 256;
    private static final String RSA_ALGORITHM = "RSA";
    private static final String AES_ALGORITHM = "AES/CBC/PKCS5Padding";

    private Socket socket;
    private SecretKey aesKey;
    private IvParameterSpec iv;

    public ClientHandler(Socket socket) {
        this.socket = socket;
    }

    public void run() {
        try (InputStream input = socket.getInputStream();
             OutputStream output = socket.getOutputStream();
             ObjectInputStream objInput = new ObjectInputStream(input);
             ObjectOutputStream objOutput = new ObjectOutputStream(output)) {
            
            KeyPair serverKeyPair = loadServerKeys();
            PublicKey clientPublicKey = getClientPublicKey();
            
            byte[] clientEncryptedData = (byte[]) objInput.readObject();
            byte[] clientSignature = (byte[]) objInput.readObject();
            
            byte[] decryptedData = decryptWithPrivateKey(clientEncryptedData, serverKeyPair.getPrivate());
            if (!verifySignature(clientSignature, decryptedData, clientPublicKey)) {
                System.out.println("Signature verification failed! Disconnecting client.");
                socket.close();
                return;
            }
            
            byte[] serverRandomBytes = generateRandomBytes(16);
            byte[] combinedBytes = concatenateBytes(decryptedData, serverRandomBytes);
            byte[] encryptedBytes = encryptWithPublicKey(combinedBytes, clientPublicKey);
            byte[] serverSignature = signData(encryptedBytes, serverKeyPair.getPrivate());
            objOutput.writeObject(encryptedBytes);
            objOutput.writeObject(serverSignature);
            
            aesKey = deriveAESKey(combinedBytes);
            iv = generateIV(combinedBytes);
            
            while (true) {
                byte[] encryptedCommand = (byte[]) objInput.readObject();
                byte[] decryptedCommand = decryptWithAES(encryptedCommand, aesKey, iv);
                String command = new String(decryptedCommand);
                
                if (command.startsWith("ls")) {
                    sendFileList(objOutput);
                } else if (command.startsWith("get")) {
                    sendFile(command.split(" ")[1], objOutput);
                } else if (command.equals("bye")) {
                    System.out.println("Client disconnected.");
                    break;
                } else {
                    System.out.println("Invalid command received: " + command);
                }
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
    
    private KeyPair loadServerKeys() throws Exception {
        return new KeyPair(getPublicKey("server.pub"), getPrivateKey("server.prv"));
    }
    
    private PublicKey getClientPublicKey() throws Exception {
        return getPublicKey("client.pub");
    }
    
    private PublicKey getPublicKey(String filename) throws Exception {
        byte[] keyBytes = Files.readAllBytes(Paths.get(filename));
        X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance(RSA_ALGORITHM);
        return keyFactory.generatePublic(spec);
    }
    
    private PrivateKey getPrivateKey(String filename) throws Exception {
        byte[] keyBytes = Files.readAllBytes(Paths.get(filename));
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance(RSA_ALGORITHM);
        return keyFactory.generatePrivate(spec);
    }
    
    private byte[] generateRandomBytes(int length) {
        byte[] bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }
    
    private SecretKey deriveAESKey(byte[] sharedSecret) {
        return new SecretKeySpec(Arrays.copyOf(sharedSecret, AES_KEY_SIZE / 8), "AES");
    }
    
    private IvParameterSpec generateIV(byte[] sharedSecret) {
        byte[] ivBytes = Arrays.copyOfRange(sharedSecret, 0, 16);
        return new IvParameterSpec(ivBytes);
    }
    
    private void sendFileList(ObjectOutputStream objOutput) throws IOException {
        File folder = new File(".");
        File[] files = folder.listFiles((dir, name) -> !name.endsWith(".prv"));
        List<String> fileNames = new ArrayList<>();
        for (File file : files) {
            fileNames.add(file.getName());
        }
        objOutput.writeObject(fileNames);
    }
    
    private void sendFile(String filename, ObjectOutputStream objOutput) throws Exception {
        File file = new File(filename);
        if (!file.exists()) {
            objOutput.writeObject(null);
            return;
        }
        
        byte[] fileContent = Files.readAllBytes(file.toPath());
        byte[] encryptedFileContent = encryptWithAES(fileContent, aesKey, iv);
        objOutput.writeObject(encryptedFileContent);
    }

    private byte[] decryptWithPrivateKey(byte[] data, PrivateKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.DECRYPT_MODE, key);
        return cipher.doFinal(data);
    }
    
    private boolean verifySignature(byte[] signature, byte[] data, PublicKey key) throws Exception {
        Signature sig = Signature.getInstance("SHA1withRSA");
        sig.initVerify(key);
        sig.update(data);
        return sig.verify(signature);
    }
    
    private byte[] concatenateBytes(byte[] a, byte[] b) {
        byte[] result = new byte[a.length + b.length];
        System.arraycopy(a, 0, result, 0, a.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }
    
    private byte[] encryptWithPublicKey(byte[] data, PublicKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }
    
    private byte[] signData(byte[] data, PrivateKey key) throws Exception {
        Signature signature = Signature.getInstance("SHA1withRSA");
        signature.initSign(key);
        signature.update(data);
        return signature.sign();
    }
    
    private byte[] encryptWithAES(byte[] data, SecretKey key, IvParameterSpec iv) throws Exception {
        Cipher cipher = Cipher.getInstance(AES_ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, key, iv);
        return cipher.doFinal(data);
    }
    
    private byte[] decryptWithAES(byte[] data, SecretKey key, IvParameterSpec iv) throws Exception {
        Cipher cipher = Cipher.getInstance(AES_ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, key, iv);
        return cipher.doFinal(data);
    }
    
}