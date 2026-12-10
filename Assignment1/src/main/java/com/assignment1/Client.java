//package com.assignment1; 

import java.io.*;
import java.net.*;
import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import java.nio.file.*;
import java.util.*;

public class Client {
    private static final String RSA_ALGORITHM = "RSA";
    private static final String AES_ALGORITHM = "AES/CBC/PKCS5Padding";

    public static void main(String[] args) {
        SecretKey aesKey = null;
        IvParameterSpec iv = null;

        if (args.length != 3) {
            System.out.println("Usage: java Client <host> <port> <userid>");
            return;
        }

        String host = args[0];
        int port = Integer.parseInt(args[1]);
        String userid = args[2];

        try (Socket socket = new Socket(host, port);
             OutputStream output = socket.getOutputStream();
             InputStream input = socket.getInputStream();
             ObjectOutputStream objOutput = new ObjectOutputStream(output);
             ObjectInputStream objInput = new ObjectInputStream(input)) {

            KeyPair clientKeyPair = loadClientKeys(userid);
            PublicKey serverPublicKey = loadServerPublicKey();

            // Generate client random bytes
            byte[] clientRandomBytes = generateRandomBytes(16);

            // Include userid in encrypted message
            byte[] initialMessage = concatenateBytes(userid.getBytes(), clientRandomBytes);
            byte[] encryptedData = encryptWithPublicKey(initialMessage, serverPublicKey);
            byte[] clientSignature = signData(encryptedData, clientKeyPair.getPrivate());

            // Send encrypted message and signature
            objOutput.writeObject(encryptedData);
            objOutput.flush();
            objOutput.writeObject(clientSignature);
            objOutput.flush();

            // Receive server response
            byte[] encryptedResponse = (byte[]) objInput.readObject();
            byte[] serverSignature = (byte[]) objInput.readObject();

            // Decrypt server response
            byte[] decryptedResponse = decryptWithPrivateKey(encryptedResponse, clientKeyPair.getPrivate());
            if (!verifySignature(serverSignature, decryptedResponse, serverPublicKey)) {
                System.out.println("Signature verification failed! Disconnecting.");
                return;
            }

            // Extract server's random bytes correctly
            byte[] serverRandomBytes = Arrays.copyOfRange(decryptedResponse, 16, 32);

            // Ensure AES key derivation matches server
            byte[] combinedBytes = concatenateBytes(clientRandomBytes, serverRandomBytes);
            aesKey = deriveAESKey(combinedBytes);
            iv = generateIV(combinedBytes);

            // Start communication loop
            Scanner scanner = new Scanner(System.in);
            while (true) {
                System.out.print("Enter command (ls, get <filename>, bye): ");
                String command = scanner.nextLine();

                // Encrypt command and send
                byte[] encryptedCommand = encryptWithAES(command.getBytes(), aesKey, iv);
                objOutput.writeObject(encryptedCommand);
                objOutput.flush();

                if (command.startsWith("ls")) {
                    Object response = objInput.readObject();
                    if (response instanceof List<?>) {
                        List<?> rawList = (List<?>) response;
                        List<String> fileList = new ArrayList<>();
                        for (Object item : rawList) {
                            if (item instanceof String) {
                                fileList.add((String) item);
                            } else {
                                System.out.println("Warning: Non-string item found in file list.");
                            }
                        }
                        System.out.println("Available files: " + String.join(", ", fileList));
                    } else {
                        System.out.println("Warning: Unexpected response type for file list.");
                    }
                } else if (command.startsWith("get")) {
                    byte[] encryptedFileContent = (byte[]) objInput.readObject();
                    if (encryptedFileContent == null) {
                        System.out.println("File not found.");
                    } else {
                        byte[] fileContent = decryptWithAES(encryptedFileContent, aesKey, iv);
                        String filename = command.split(" ")[1];
                        Files.write(new File(filename).toPath(), fileContent);
                        System.out.println("File downloaded: " + filename);
                    }
                } else if (command.equals("bye")) {
                    System.out.println("Disconnecting from server.");
                    break;
                } else {
                    System.out.println("Invalid command. Please try again.");
                }

                // Ensure IV updates correctly
                iv = updateIV(iv);
            }
        } catch (FileNotFoundException e) {
            System.out.println("Error: Key file not found. Ensure key files are present.");
        } catch (IOException e) {
            System.out.println("Network error: " + e.getMessage());
        } catch (Exception e) {
            System.out.println("Client encountered an error: " + e.getMessage());
            e.printStackTrace();
        }
    }

    private static KeyPair loadClientKeys(String userid) throws Exception {
        byte[] pubKeyBytes = Files.readAllBytes(Paths.get(userid + ".pub"));
        byte[] prvKeyBytes = Files.readAllBytes(Paths.get(userid + ".prv"));

        X509EncodedKeySpec pubSpec = new X509EncodedKeySpec(pubKeyBytes);
        PKCS8EncodedKeySpec prvSpec = new PKCS8EncodedKeySpec(prvKeyBytes);

        KeyFactory keyFactory = KeyFactory.getInstance(RSA_ALGORITHM);
        PublicKey pubKey = keyFactory.generatePublic(pubSpec);
        PrivateKey prvKey = keyFactory.generatePrivate(prvSpec);

        return new KeyPair(pubKey, prvKey);
    }

    private static PublicKey loadServerPublicKey() throws Exception {
        byte[] pubKeyBytes = Files.readAllBytes(Paths.get("server.pub"));
        X509EncodedKeySpec pubSpec = new X509EncodedKeySpec(pubKeyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance(RSA_ALGORITHM);
        return keyFactory.generatePublic(pubSpec);
    }

    private static byte[] generateRandomBytes(int length) {
        byte[] bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    private static byte[] concatenateBytes(byte[] a, byte[] b) {
        byte[] result = new byte[a.length + b.length];
        System.arraycopy(a, 0, result, 0, a.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }

    private static byte[] encryptWithPublicKey(byte[] data, PublicKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }

    private static byte[] signData(byte[] data, PrivateKey key) throws Exception {
        Signature signature = Signature.getInstance("SHA1withRSA");
        signature.initSign(key);
        signature.update(data);
        return signature.sign();
    }

    private static byte[] decryptWithPrivateKey(byte[] data, PrivateKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.DECRYPT_MODE, key);
        return cipher.doFinal(data);
    }

    private static boolean verifySignature(byte[] signature, byte[] data, PublicKey key) throws Exception {
        Signature sig = Signature.getInstance("SHA1withRSA");
        sig.initVerify(key);
        sig.update(data);
        return sig.verify(signature);
    }

    private static SecretKey deriveAESKey(byte[] sharedSecret) {
        return new SecretKeySpec(Arrays.copyOf(sharedSecret, 32), "AES");
    }

    private static IvParameterSpec generateIV(byte[] sharedSecret) {
        byte[] ivBytes = Arrays.copyOfRange(sharedSecret, 0, 16);
        return new IvParameterSpec(ivBytes);
    }

    private static byte[] encryptWithAES(byte[] data, SecretKey key, IvParameterSpec iv) throws Exception {
        Cipher cipher = Cipher.getInstance(AES_ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, key, iv);
        return cipher.doFinal(data);
    }

    private static byte[] decryptWithAES(byte[] data, SecretKey key, IvParameterSpec iv) throws Exception {
        Cipher cipher = Cipher.getInstance(AES_ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, key, iv);
        return cipher.doFinal(data);
    }

    private static IvParameterSpec updateIV(IvParameterSpec iv) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] newIV = md.digest(iv.getIV());
        return new IvParameterSpec(newIV);
    }
}