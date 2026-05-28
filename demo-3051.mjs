#!/usr/bin/env node

import { MongoClient } from 'mongodb';
import { MongoServerError } from 'mongodb';
import fs from 'fs'; 
import QRCode from 'qrcode';
import express from 'express';
import axios from 'axios';
import { engine } from 'express-handlebars';
import bodyParser from 'body-parser';
import http from 'http';
import {
    pjclHex2BitArray,
    pjclBitArray2Hex,
    pjclHex2ByteArray,
    pjclByteArray2Hex,
    pjclByteArray2BitArray,
    pjclBitArray2BigInt,
    pjclHex2BigInt,
    pjclRBG128Instantiate,
    pjclRBG128Reseed,
    pjclCurve_P256,
    pjclSHA256,
    pjclRBGGen,
    pjclECDSAValidatePublicKey,
    pjclECDSAVerifyMsg,
    pjclStRndHex
} from 'pjcl/pjcl-with-argument-checking.js';
import {
    jsonUtilsObject2Hex,
    jsonUtilsHex2Object,
    jsonUtilsObject2BitArray
} from "./json-utils.js";

// making pjcl.js available to views
//
// pjcl.js must be in dot for json-utils.js until i put json-utils on npm
// but it must be put there before running the demo, rather than copying to it
//
let pjclCopiedToStatic = false;
let jsonUtilsCopiedToStatic = false;
//
fs.copyFile("./node_modules/pjcl/pjcl.js", "./static/pjcl.js", function(err) {
    if (err) throw new Error(err);
    pjclCopiedToStatic = true;
});
//
fs.copyFile("./json-utils.js", "./static/json-utils.js", function(err) {
    if (err) throw new Error(err);
    jsonUtilsCopiedToStatic = true;
});

// setting up a good source of entropy
//
const rbgStateObject = new Object();
const rbgSecurityStrength = 128;
const reseedPeriod = 604093; // a little over 10 minutes
//
function getDevRandomBits(bitLength, f) {
    const byteLength = bitLength / 8;
    const buf = Buffer.alloc(byteLength); 
    (function fillBuf(bufPos) {
        let remaining = byteLength - bufPos;
        if (remaining == 0) {
            f(buf.toString('hex'));
            return;
        }
        fs.open('/dev/random', 'r', function(err, fd) {
            if (err) throw new Error(err);
            fs.read(fd, buf, bufPos, remaining, 0, function(err, bytesRead) {
                if (err) throw new Error(err);
                bufPos += bytesRead;
                fs.close(fd, function(err) {
                    if (err) throw new Error(err);
                    fillBuf(bufPos);
                });
            });
        });
    })(0);
}
//
let rbgStateInitialized = false;
//
getDevRandomBits(rbgSecurityStrength, function(hex) {
    pjclRBG128Instantiate(rbgStateObject, pjclHex2BitArray(hex));
    rbgStateInitialized = true;            
    reseedPeriodically(reseedPeriod);
});
//
function reseedPeriodically(period) {
    setTimeout(getDevRandomBits, period, rbgSecurityStrength, function(hex) {
        pjclRBG128Reseed(rbgStateObject, pjclHex2BitArray(hex));
        reseedPeriodically(period);
    });
}

const connectionString = "mongodb://localhost:27017";
const mongoClient = new MongoClient(connectionString);

const ttl_for_repl_sessions = 300; // 5 minutes
const ttl_for_driver_records = 604800; // 1 week

let db, dlNumbers, driverRecords, uniqueIds, replSessions;
async function connectToDb() {
    await mongoClient.connect();
    db = mongoClient.db('rstaDb');

    dlNumbers = db.collection('dlNumbers');
    await dlNumbers.createIndex({ dlNumber: 1 }, { unique: true });

    driverRecords = db.collection('driverRecords');
    await driverRecords.createIndex(
	{ "createdAt": 1 },
	{ expireAfterSeconds: ttl_for_driver_records }
    );
    // unique index for more efficient search
    // but will not catch and handle duplicate error
    // because it will occur with negligible probability
    await driverRecords.createIndex({ retrievalToken: 1 }, { unique: true });

    uniqueIds = db.collection('uniqueIds');
    await uniqueIds.createIndex({ uniqueId: 1 }, { unique: true });

    replSessions = db.collection('replSessions');
    await replSessions.createIndex(
	{ "createdAt": 1 },
	{ expireAfterSeconds: ttl_for_repl_sessions }
    );
    await replSessions.createIndex({ replSessionId: 1 }, { unique: true });
}
connectToDb();

const cleanup = async () => {
  await mongoClient.close();
  process.exit(0);
};
process.on('SIGINT', cleanup);
process.on('SIGTERM', cleanup);

const app = express();
app.engine("handlebars", engine());
app.set("view engine", "handlebars");
app.set('views', './views');

http.createServer(app).listen(3051);
console.log("listening on port 3051");

app.use(express.static('static'));
app.use(bodyParser.urlencoded({ extended: true }));

app.use(function(req,res,next) {
    if (
	!pjclCopiedToStatic ||
	!jsonUtilsCopiedToStatic ||
	!rbgStateInitialized
    ) {
        res.status(503).send('SERVER BUSY, TRY AGAIN LATER');
    }
    else {
        next();
    }
});

app.get('/', (req, res) => {
    res.redirect(303, "/admin-home-page.html");
});

app.get("/admin-home-page.html", (req,res) => {
    res.render("admin-home-page.handlebars", {});
});

app.get('/reset-driver-records', async (req, res) => {
    await driverRecords.deleteMany({});
    const list = await driverRecords.find({}).toArray();
    const list_hex = jsonUtilsObject2Hex(list);
    res.render("list-driver-records.handlebars", {
	list_hex
    });
});

app.get('/list-driver-records', async (req, res) => {
    const list = await driverRecords.find().sort({ _id: 1 }).toArray();
    const list_hex = jsonUtilsObject2Hex(list);
    res.render("list-driver-records.handlebars", {
	list_hex
    });
});

app.get('/create-driver-record', async (req, res) => {

    // 32 hex digits = 128 bits, cryptographically random
    const retrievalToken = pjclBitArray2Hex(pjclRBGGen(rbgStateObject, rbgSecurityStrength, rbgSecurityStrength)).toUpperCase();

    let dlNumber; 
    let found = false;
    while (!found) {
	try {
	    dlNumber = pjclStRndHex(8).toUpperCase(); // 8 hex digits, statistically random
	    await dlNumbers.insertOne({dlNumber: dlNumber});
	    found = true;
	} catch (error) {
	    if (!(error instanceof MongoServerError) || !(error.code === 11000)) {
		res.render("message.handlebars", {
		    msg: "A dlNumber could be not be generated"
		});
		return;
	    }
	};
    };
    
    const today = new Date();
    const year = today.getFullYear();
    const yearPlus5 = today.getFullYear() + 5;
    const month = today.getMonth() + 1; // getMonth() returns 0-11, so add 1 for 1-12
    const day = today.getDate();
    const YYYY_MM_DD = `${year}-${month.toString().padStart(2, '0')}-${day.toString().padStart(2, '0')}`;
    const YYYYplus5_MM_DD = `${yearPlus5}-${month.toString().padStart(2, '0')}-${day.toString().padStart(2, '0')}`;
    const issuance = YYYY_MM_DD ;
    const expiration = YYYYplus5_MM_DD;

    const issuer = "RSTA";

    res.render("create-driver-record.handlebars", {
	retrievalToken,
	dlNumber,
	issuance,
	expiration,
	issuer
    });
});

app.post('/add-driver-record-to-list', async (req, res) => {
    const email = req.body.email;
    const driverRecord_hex = req.body.driverRecord_hex;
    const driverRecord_object = jsonUtilsHex2Object(driverRecord_hex);
    await driverRecords.insertOne(driverRecord_object);

    const retrievalToken = driverRecord_object.retrievalToken;
    res.render("driver-record-created.handlebars", {
	email,
	driverRecord_hex,
	retrievalToken
    });
});

app.get('/generateQR', async (req, res) => {
    try {
	const credentialIssuanceURL = req.query.credentialIssuanceURL;
	const qrCodeImage = await QRCode.toDataURL(credentialIssuanceURL);
	res.render('showQR.handlebars', {
	    qrCodeImage,
	    credentialIssuanceURL
	});
    } catch (err) {
	console.error('Error generating QR code:', err);
	res.status(500).send('Internal Server Error');
    }
});

// used by v5-ci
//
app.get('/find-driver-record', async (req,res) => {
    const retrievalToken = req.query.retrievalToken;
    const query = { retrievalToken };
    const driverRecord = await driverRecords.findOne(query);
    res.json(driverRecord);
});

async function certificateSigningRequest(signedCSR_hex) {
    const signedCSR_object = jsonUtilsHex2Object(signedCSR_hex);

    // subject public key validation
    //
    const subjectPubKey = signedCSR_object.subjectPubKey;
    const Q_x_hex = subjectPubKey.Q_x_hex;
    const Q_y_hex = subjectPubKey.Q_y_hex;
    const x = pjclHex2BigInt(Q_x_hex);
    const y = pjclHex2BigInt(Q_y_hex);
    const Q = {x:x, y:y, z:[1]};
    if (!pjclECDSAValidatePublicKey(Q,pjclCurve_P256)) {
        return null;
    }

    // using the retrieval token in the signedCSR_object to retrieve the attributes
    const retrievalToken = signedCSR_object.retrievalToken;
    const query = { retrievalToken };
    const driverRecord = await driverRecords.findOne(query); // null if not found
    const attributes = driverRecord.attributes;

    // verification of the signatureBySubject
    //
    const signatureBySubject = signedCSR_object.signatureBySubject;
    const r = pjclHex2BigInt(signatureBySubject.r_hex);
    const s = pjclHex2BigInt(signatureBySubject.s_hex);
    const unsignedCSR_object = {
	retrievalToken,
	attributes,
	subjectPubKey: signedCSR_object.subjectPubKey
    }
    const unsignedCSR = jsonUtilsObject2BitArray(unsignedCSR_object);
    if (!pjclECDSAVerifyMsg(pjclCurve_P256,Q,unsignedCSR,r,s)) {
	return null;
    }

    // the full disclosure and selective disclosure certificates
    // are sent to the hsm over a secure connection and 
    // separately signed with the RSTA CA's private key;
    // in this demo, the secure connection is simulated by a localhost connection
    //
    const hsmSigningUrl = 'http://localhost:3054/sign-object'; 

    // unsigned full disclosure certificate
    //
    const unsignedFdCert_object = {
	attributes,
	subjectPubKey: signedCSR_object.subjectPubKey
    };

    // obtaining from the hsm:
    // - the CA's signature on the full disclosure certificate, and
    // - a certificate chain with the CA's certificate and the Trust Registry root certificate
    //
    const fdResponse = await axios.post(hsmSigningUrl, unsignedFdCert_object, {
        headers: {
	    'Content-Type': 'application/json'
	}
    });
    const signatureOnFdCert = fdResponse.data.signature;
    const certChainForFdCert = fdResponse.data.certChain;
    const signedFdCert = {
	attributes,
	subjectPubKey: signedCSR_object.subjectPubKey,
	signatureOnFdCert
    };

    // constructing the selective disclosure certificate
    // and obtaining the signature and certificate chain
    // from the hsm
    //
    let saltedAttributesWithDigests = [];
    let digestsWithoutAttributes = [];
    for (const [attribute, value] of Object.entries(attributes)) {
	const salt_bitArray = pjclRBGGen(rbgStateObject, rbgSecurityStrength, rbgSecurityStrength);
	const salt_hex = pjclBitArray2Hex(salt_bitArray);
	const saltedAttribute = {name: attribute, value, salt_hex};
	const saltedAttribute_bitArray = jsonUtilsObject2BitArray(saltedAttribute);
	const attributeDigest = pjclSHA256(saltedAttribute_bitArray);
	const digest_hex = pjclBitArray2Hex(attributeDigest);
	const saltedAttributeWithDigest = {saltedAttribute, digest_hex};
	saltedAttributesWithDigests.push(saltedAttributeWithDigest);
	digestsWithoutAttributes.push({digest_hex});
    };
    const toBeSigned_object = {
	digestsWithoutAttributes,
	subjectPubKey: signedCSR_object.subjectPubKey
    };

    const sdResponse = await axios.post(hsmSigningUrl, toBeSigned_object, {
        headers: {
	    'Content-Type': 'application/json'
	}
    });
    const signatureOnSdCert = sdResponse.data.signature;
    //
    // certChainForSdCert should be the same as certChainForFdCert,
    // except in the extremely unlikely event that
    // the hsm configuration has changed between the signature requests
    // for the full disclosure and selective disclosure certificates
    //
    const certChainForSdCert = sdResponse.data.certChain;
    const signedSdCert = {
	saltedAttributesWithDigests,
	subjectPubKey: signedCSR_object.subjectPubKey,
	signatureOnSdCert
    };

    // the retrieval token is needed for the replication passkey
    //
    const certsAndChainsAndRetrievalToken = {
	fdCert: signedFdCert,
	fdChain: certChainForFdCert,
	sdCert: signedSdCert,
	sdChain: certChainForSdCert,
	retrievalToken
    }
    return certsAndChainsAndRetrievalToken;
}

app.post('/certificate-signing-request', async (req,res) => {
    const signedCSR_hex = req.body.signedCSR_hex;
    const certsAndChainsAndRetrievalToken = await certificateSigningRequest(signedCSR_hex);
    res.json(certsAndChainsAndRetrievalToken);
});

app.post('/replica-signing-request', async (req,res) => {
    const signedCSR_hex = req.body.signedCSR_hex;
    // using the same function certificateSigningRequest() as above
    const certsAndChainsAndRetrievalToken = await certificateSigningRequest(signedCSR_hex);
    const domainDesignation = req.body.domainDesignation;
    const credRequest_hex = req.body.credRequest_hex;
    const credRequest = jsonUtilsHex2Object(credRequest_hex);
    res.json({
	certsAndChainsAndRetrievalToken,
	domainDesignation,
	credRequest
    });
});

app.post('/register-replication-passkey', async (req, res) => {
    const retrievalToken = req.body.retrievalToken;
    const passkeyId_hex = req.body.passkeyId_hex;
    const Q_x_hex = req.body.Q_x_hex;
    const Q_y_hex = req.body.Q_y_hex;
    const spki_DER_hex = req.body.spki_DER_hex;

    if (spki_DER_hex.slice(-128, -64) !== Q_x_hex) {
	throw new Error("x coordinate does not agree with DER public key");
    }
    if (spki_DER_hex.slice(-64) !== Q_y_hex) {
	throw new Error("y coordinate does not agree with DER public key");
    }

    const filter = { retrievalToken };
    const updateDoc = { $set: { replication: { passkeyId_hex, Q_x_hex, Q_y_hex, spki_DER_hex }}};
    await driverRecords.updateOne(filter, updateDoc);
    res.json("done");
});

// Unique IDs
//
// genUniqueId generates a uniqueId as a statistically random integer
// between 100,000 and 999,999 that is unique in the context of the
// carRentalsDb database
//
async function genUniqueId() {
    let found = false;
    let uniqueId;
    while (!found) {
        try {
            uniqueId = 100000 + Math.floor(Math.random() * 900000);
            await uniqueIds.insertOne({ uniqueId });
            found = true;
        } catch (error) {
            if (error.code === 11000) {
                console.log("Duplicate value", error.keyValue);
            }
	    else {
		throw error;
	    }
	}
    }
    return uniqueId;
}

async function createReplPasskeyVerifSession(domainDesignation, credRequest) {
    const replSessionId = await genUniqueId();
    const replChallenge_hex = pjclBitArray2Hex(pjclRBGGen(rbgStateObject,rbgSecurityStrength,rbgSecurityStrength));
    const result = await replSessions.insertOne({
        createdAt: new Date(),
        replSessionId,
        replChallenge_hex,
	domainDesignation,
	credRequest
    });
    return { replSessionId, replChallenge_hex };
}

app.post('/cred-request', async (req, res) => {
    const credType = req.body.credType;
    const attrs_hex = (credType == "selectiveDisclosure") ? req.body.attrs_hex : null;
    const callbackEndpoint = req.body.callbackEndpoint;

    const callbackURL = new URL(callbackEndpoint);
    const hostname = callbackURL.hostname;
    const url = `https://v5-data-registry.pomcor.com/domain-designation?hostname=${hostname}`;
    const response = await fetch(url);
    const domainDesignation = await response.text();

    const credRequest = {
	sessionId: req.body.sessionId,
	credType,
	attrs_hex,
	challenge_hex: req.body.challenge_hex,
	callbackEndpoint
    }

    const { replSessionId, replChallenge_hex } =
	  await createReplPasskeyVerifSession(domainDesignation, credRequest);
    res.json({
	domainDesignation,
	replSessionId,
	replChallenge_hex
    });
});

app.post('/verify-repl-passkey', async (req, res) => {
    const replSessionId = req.body.replSessionId;
    const replChallenge_hex = req.body.replChallenge_hex;
    const authenticatorData_hex = req.body.authenticatorData_hex;
    const authenticatorData_bitArray = pjclHex2BitArray(authenticatorData_hex);
    const clientDataJSON_hex = req.body.clientDataJSON_hex;
    const clientDataJSON_bitArray = pjclHex2BitArray(clientDataJSON_hex);
    const clientDataHash = pjclSHA256(clientDataJSON_bitArray);
    const signatureBase = authenticatorData_bitArray.concat(clientDataHash);

    const clientDataJSON = jsonUtilsHex2Object(clientDataJSON_hex);

    const clientDataHash_hex = pjclBitArray2Hex(clientDataHash);

    // extracting the challenge from clientDataJSON for verification
    //
    const challengeInSBase_base64Url = clientDataJSON.challenge;
    const challengeInSBase_byteArray = Buffer.from(challengeInSBase_base64Url, 'base64');
    const challengeInSBase_hex = pjclByteArray2Hex(challengeInSBase_byteArray);

    // see user.id in v5-ci/views/credential-issued.handlebars
    // and app.get('/create-driver-record'...) above
    //
    const retrievalToken = req.body.userHandle_hex.toUpperCase();

    const signature_hex = req.body.signature_hex;
    const signature_DER = pjclHex2ByteArray(signature_hex);

    const r_length = signature_DER[3];
    const r_position = 4;
    const r_byteArray = signature_DER.slice(r_position, r_position + r_length);
    const r_bitArray = pjclByteArray2BitArray(r_byteArray);
    const r = pjclBitArray2BigInt(r_bitArray);

    const s_length = signature_DER[3 + 1 + 1 + r_length];
    const s_position = 4 + 1 + 1 + r_length;
    const s_byteArray = signature_DER.slice(s_position, s_position + s_length);
    const s_bitArray = pjclByteArray2BitArray(s_byteArray);
    const s = pjclBitArray2BigInt(s_bitArray);

    const driverRecordsQuery = { retrievalToken };
    const driverRecord = await driverRecords.findOne(driverRecordsQuery);
    const replSessionQuery = { replSessionId: Number(replSessionId) };
    const replSession = await replSessions.findOne(replSessionQuery);
    
    if (driverRecord == null) {
	res.json({ noCredentialFound: true });
	return;
    }

    const Q_x_hex = driverRecord.replication.Q_x_hex;
    const Q_y_hex = driverRecord.replication.Q_y_hex;
    const x = pjclHex2BigInt(Q_x_hex);
    const y = pjclHex2BigInt(Q_y_hex);
    const Q = {x:x, y:y, z:[1]};

    if (challengeInSBase_hex !== replChallenge_hex) {
	res.json({ error: "Incorrect passkey challenge" });
	return;
    }
    if (!pjclECDSAVerifyMsg(pjclCurve_P256,Q,signatureBase,r,s)) {
	res.json({ error: "Incorrect passkey signature" });
	return;
    }
    if (replSession == null) {
	res.json({ error: "Replication timeout" });
	return;
    }
    else {
	res.json({
	    retrievalToken,
	    credentialAttributes: driverRecord.attributes,
	    domainDesignation: replSession.domainDesignation,
	    credRequest: replSession.credRequest
	});
    }
});	   

app.use(function(req,res) {
    res.status(404).send('NOT FOUND');
});
app.use(function(err,req,res,next) {
    console.log("Error: " + err.stack);
    res.status(500).send('INTERNAL ERROR');
});

