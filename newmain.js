const g = 2n;
const p = BigInt("25621286933162998650730646479957704213201457093854168641029603752956465200618907661905177255896378609845198411637816740391758984475486510719440685323021277661975865940919168938728156209435997087660387783963551460959781050596929530514094176935804281571394298522806368134731937406174964183974731185789675547132017293034149183494530640798054640248192927901116478493060551395514962019480851539007691332284741571063018536620276652999703918714907419811140274613803002170401871143955228932233020811512104197254947174601814607769223520728866292641030876731065182133067356635228783649204445451024901462764888468252453948301239");
const maxTime = 3*3600*1000;
const minCharBigMessage = 40;
const divisorOfLength = 20;
const offsetOfTime = 5;
const chunkSize = 1000;

// takes : bytes array
// returns : string or null
function detectImageFormat(bytes) {

    // PNG
    if (
        bytes[0] === 0x89 &&
        bytes[1] === 0x50 &&
        bytes[2] === 0x4E &&
        bytes[3] === 0x47 &&
        bytes[4] === 0x0D &&
        bytes[5] === 0x0A &&
        bytes[6] === 0x1A &&
        bytes[7] === 0x0A
    ) return "image/png";

    // JPG
    if (
        bytes[0] === 0xFF &&
        bytes[1] === 0xD8 &&
        bytes[2] === 0xFF
    ) return "image/jpeg";

    // GIF
    if (
        bytes[0] === 0x47 &&
        bytes[1] === 0x49 &&
        bytes[2] === 0x46 &&
        bytes[3] === 0x38
    ) return "image/gif";

    // WebP
    if (
        bytes[0] === 0x52 &&
        bytes[1] === 0x49 &&
        bytes[2] === 0x46 &&
        bytes[3] === 0x46 &&
        bytes[8] === 0x57 &&
        bytes[9] === 0x45 &&
        bytes[10] === 0x42 &&
        bytes[11] === 0x50
    ) return "image/webp";

    return null;
}

// takes : bigint, bigint, bigint
// returns : bigint
function exp(g, a, p) {
    let r = 1n;

    while (a > 0n) {
        if (a % 2n === 1n) {
            r = (r * g) % p;
        }

        g = (g * g) % p;
        a = a / 2n;
    }

    return r;
}

// takes : T array
// void
function shuffle(result) {
    for (let i = result.length - 1; i > 0; i--) {
        const j = randomInt(i + 1);
        [result[i], result[j]] = [result[j], result[i]];
    }
}

// takes : number
// returns : number
function randomInt(max) {
    const maxUint32 = 0x100000000;
    const limit = maxUint32 - (maxUint32 % max);
    const random = new Uint32Array(1);
    let value;
    do {
        crypto.getRandomValues(random);
        value = random[0];
    } while (value >= limit);
    return value % max;
}

// takes : number
// returns : bytes array
function randomBytes(n) {
    return crypto.getRandomValues(new Uint8Array(n));
}

// takes : bigint
// returns : string
function BItoBase36(bi) {
    return bi.toString(36);
}

// takes : string
// returns : bigint
function base36ToBI(str) {
    str = str.replace(" ", "").replace("\n", "").toLowerCase();
    const chars = '0123456789abcdefghijklmnopqrstuvwxyz';
    let result = 0n;
    for (const char of str) {
        const ind = chars.indexOf(char);
        if (ind === -1) {
            alert("Invalid code!");
            throw new Error();
        }
        result = result * 36n + BigInt(ind);
    }
    return result;
}

// takes : bytes array
// returns : string
function bytesToBase16(b) {
    let r = "";
    for(let byte of b) {
        let s = byte.toString(16);
        if (s.length === 1) {
            s = "0"+s;
        }
        r += s;
    }
    return r;
}

// takes : string
// returns : bytes array
function base16ToBytes(t, nocheck = false) {
    if (!nocheck) {
        t = t.replace(" ", "").replace("\n", "").toLowerCase();
    }
    if (t.length % 2 != 0) {
        alert("Error: crypted message/signature invalid format! (odd length)");
        throw new Error();
    }
    let r = new Uint8Array(t.length/2);
    for(let i = 0, j = 0; i < t.length-1; i += 2, j++) {
        r[j] = parseInt(""+t[i]+t[i+1], 16);
        if (r[j].toString() === "NaN") {
            alert("Error: crypted message/signature invalid format! (NaN)");
            throw new Error();                        
        } else if ("0123456789abcdef".indexOf(t[i+1]) === -1) {
            alert("Error: crypted message/signature invalid format! (incorrect 2nd digit)");
            throw new Error();
        }
    }
    return r;
}

// takes : string
// returns : bytes array
function textToBytes(s) {
    return new TextEncoder().encode(s);
}

// takes : bytes array
// returns : string
function bytesToText(b) {
    return new TextDecoder().decode(b);
}

// takes : bigint
// returns : bytes array
function BItoBytes(n) {
    let hex = n.toString(16);

    if (hex.length % 2) hex = "0" + hex;

    if (hex.length === 0) hex = "00";

    const bytes = new Uint8Array(hex.length / 2);

    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }

    return bytes;    
}

// takes : bytes array
// returns : bigint
function bytesToBI(arr) {
    let a = 0n;
    for (let byte of arr) {
        a = (a << 8n) | BigInt(byte);
    }
    return a;
}

// takes : bytes array
// returns : crypto key (Promise)
async function bytesToCryptoKey(Sbytes) {
    const keyMaterial = await crypto.subtle.importKey(
        "raw",
        Sbytes,
        "HKDF",
        false,
        ["deriveKey"]
    );

    const key = await crypto.subtle.deriveKey(
        {
            name: "HKDF",
            hash: "SHA-256",
            salt: new Uint8Array(0),
            info: new Uint8Array(0)
        },
        keyMaterial,
        {
            name: "AES-GCM",
            length: 256
        },
        false,
        ["encrypt", "decrypt"]
    );
    return key;
}

// takes : bytes array, bytes array
// returns : bytes array (Promise)
async function bytesToKeySaltedBytes(sig, ownSalt) {
    const keyMaterial = await crypto.subtle.importKey(
        "raw",
        sig,
        "PBKDF2",
        false,
        ["deriveBits"]
    );
    const bits = await crypto.subtle.deriveBits(
        {
            name: "PBKDF2",
            salt: ownSalt,
            iterations: 300000,
            hash: "SHA-256"
        },
        keyMaterial,
        128
    );
    return new Uint8Array(bits);
}

// takes : bigint, bigint, bigint 
// returns : bigint
function getA(g, a, p) {
    return exp(g, a, p);
}

// takes : bigint, bigint, bigint
// returns : bigint
function getS(B, a, p) {
    return exp(B, a, p);
}

// takes : string, crypto key
// returns : string (Promise)
async function decryptAsync(s, key, noerror = false) {
    s = s.replace(" ", "").replace("\n", "").toLowerCase();
    if (s.endsWith("#")) {
        s = s.substring(0, s.length-1);
    }
    const [ivB16, encryptedText] = s.split(":");
    if (encryptedText === undefined) {
        alert("Error: crypted message/signature invalid format! (no ':' present)");
        throw new Error();
    }
    const iv = base16ToBytes(ivB16, true);
    try {
        const decrypted = await crypto.subtle.decrypt(
            {
                name: "AES-GCM",
                iv: iv,
                tagLength:64
            },
            key,
            base16ToBytes(encryptedText, true)
        );
        return bytesToText(new Uint8Array(decrypted));
    } catch (e) {
        if (noerror) {
            return null;
        } else {
            alert("The message/signature cannot be decrypted! (tag error)");
            throw new Error();
        }
    }
}

// takes : string, crypto key
// returns : string (Promise)
async function encryptAsync(s, key) {
    const iv = randomBytes(6);
    const encrypted = await crypto.subtle.encrypt(
        {
            name: "AES-GCM",
            iv: iv,
            tagLength:64
        },
        key,
        new TextEncoder().encode(s)
    );
    return bytesToBase16(iv)+":"+bytesToBase16(new Uint8Array(encrypted))+"#";
}

// void
function goToEncrypt() {
    const encrypt = document.getElementById("encrypt");
    const decrypt = document.getElementById("decrypt");
    decrypt.style.display = "none";
    encrypt.style.display = "block";
    const textOutput = document.getElementById("textOutput");
    textOutput.textContent = "";
}

// void
function goToDecrypt() {
    const encrypt = document.getElementById("encrypt");
    const decrypt = document.getElementById("decrypt");
    encrypt.style.display = "none";
    decrypt.style.display = "block";
    const textInput = document.getElementById("textInput");
    if (textInput.value.length > minCharBigMessage) {
        const ans = confirm("Do you want to delete your message for security ?");
        if (!ans) {
            return;
        }
    }
    textInput.value = "";
}

var A;
var nameContact;
var signatureCrypted;
var expectedSignature;
var fakePasswords;
var mySalt;
var interval = null;
var dateBeginning = null;
var imageUrl;

// void
function deleteSignatureCrypted() {
    document.getElementById("signatureOutput").textContent = "";
    document.getElementById("signatureOutput").remove();
    signatureCrypted = null;
}

(() => {
    var a;
    var signatureText;
    var key;

    // void
    function delete_a() {
        a = null;
    }

    // void
    function step0() {
        a = bytesToBI(randomBytes(32));
        A = getA(g, a, p);
        const Aoutput = document.getElementById("Aoutput");
        Aoutput.textContent = BItoBase36(A);
    }

    function deleteIfOutdated() {
        if (dateBeginning !== null && Date.now() - dateBeginning > maxTime) {
            hideSensibleInformation();
            a = null;
            signatureText = null;
            key = null;
            document.body.remove();
            window.location.reload();
        }
    }

    async function step1_2() {
        const r = new Array(messagesLength);
        const passwordHashs = new Array(messagesLength);
        for(let X = 0; X < messagesLength; X++) {
            const messageNameX = document.getElementById("messageName"+X).value;
            let fakePasswordX = document.getElementById("fakePassword"+X).value;
            const secretMessageInputX = document.getElementById("secretMessageInput"+X).value;
            if (fakePasswordX === "" || secretMessageInputX === "") {
                alert("Please, fill all mandatory fields!");
                throw new Error();
            }
            r[X] = new Map();
            r[X]["name"] = messageNameX;
            const thekey = await bytesToKeySaltedBytes(textToBytes(fakePasswordX), textToBytes(nameContact));
            r[X]["passwordHash"] = bytesToBase16(thekey);
            const thehashStored = await bytesToKeySaltedBytes(textToBytes(fakePasswordX), base16ToBytes(localStorage.getItem("salt")));
            passwordHashs[X] = bytesToBase16(thehashStored);
            // security
            fakePasswordX = "";
            document.getElementById("fakePassword"+X).value = "";
            document.getElementById("fakePassword"+X).remove();
            //
            r[X]["secretMessage"] = await encryptAsync(secretMessageInputX, await bytesToCryptoKey(thekey));
        }
        signatureCrypted = await encryptAsync(signatureText+"\0"+JSON.stringify(r), key);
        const signatureOutput = document.getElementById("signatureOutput");
        signatureOutput.textContent = signatureCrypted;

        const existingPasswordHashs = JSON.parse(localStorage.getItem("passwordHashs"));
        existingPasswordHashs.push(...passwordHashs);
        shuffle(existingPasswordHashs);
        localStorage.setItem("passwordHashs", JSON.stringify(existingPasswordHashs));

        const step1_2 = document.getElementById("step1_2");
        const step1 = document.getElementById("step1");
        step1_2.style.display = "none";
        step1.style.display = "block";
    }

    // void (Promise)
    async function step1() {
        let password = document.getElementById("passwordInput").value;
        if (password === "") {
            alert("You need to put a password!");
            return;
        }
        let salt = localStorage.getItem("salt");
        if (salt === null) {
            salt = randomBytes(16);
            localStorage.setItem("salt", bytesToBase16(salt));
        } else {
            salt = base16ToBytes(salt);
        }
        const passwordHash = bytesToBase16(await bytesToKeySaltedBytes(textToBytes(password), salt));
        let passwordHashs = localStorage.getItem("passwordHashs");
        if (passwordHashs === null) {
            localStorage.setItem("passwordHashs", JSON.stringify([passwordHash]));
        } else {
            passwordHashs = JSON.parse(passwordHashs);
            let oneFound = false;
            for(let ph of passwordHashs) {
                if (ph === passwordHash) {
                    oneFound = true;
                }
            }
            if (!oneFound) {
                printInfo("passwordError", `Incorrect password! (<a href="#" onclick="resetPassword();return false;">Reset Password</a>?)`, true);
                return;
            }
        }

        // cannot stay open more than 3 hours starting from now
        dateBeginning = Date.now();
        setInterval(deleteIfOutdated, 1000);

        // get the signature as text
        nameContact = nameInput.value.trim().toLowerCase();
        if (nameContact === "") {
            alert("The contact name field must not be empty!");
            return;
        }
        signatureText = bytesToBase16(await bytesToKeySaltedBytes(textToBytes(password), textToBytes(nameContact)));

        // delete password
        password = "";
        document.getElementById("passwordInput").value = "";
        document.getElementById("passwordInput").remove();

        // get the key and print the hash8
        const B = base36ToBI(document.getElementById("Binput").value.trim().toLowerCase());
        const S = BItoBytes(getS(B, a, p));
        delete_a();
        const sessionCode = hash8(S);

        for(let i = 1; i <= 3; i++) {
            const sessionCodeOutput = document.getElementById("sessionCodeOutput"+i);
            sessionCodeOutput.style.color = `#${sessionCode}`;
            sessionCodeOutput.textContent = sessionCode;
        }

        key = await bytesToCryptoKey(S);

        // get the salt for this contact (or null if new contact)
        mySalt = localStorage.getItem("saltOf"+nameContact);

        // check if an expected signature already exists for the contact
        expectedSignature = localStorage.getItem("signatureOf"+nameContact);

        // if it doesn't, allow to write a new one
        if (expectedSignature === null) {
            const unknownContact = document.getElementById("unknownContact");
            unknownContact.style.display = "block";
            newContact();
            const step0 = document.getElementById("step0");
            const step1_2 = document.getElementById("step1_2");
            step0.style.display = "none";
            step1_2.style.display = "block";
        // else, print that it will follow the same expected signature
        } else {
            fakePasswords = JSON.parse(localStorage.getItem("fakePasswordsOf"+nameContact));
            // crypt signature
            signatureCrypted = await encryptAsync(signatureText, key);

            // if too little to use the copy chunk option, hide the button
            if (signatureCrypted.length < copyChunkSize) {
                document.getElementById("signatureChunkButton").style.display = "none";
            }

            const signatureOutput = document.getElementById("signatureOutput");
            signatureOutput.textContent = signatureCrypted;

            knownContact();
            // switch from step0 (B+password+name) to step1 (both signatures)
            const step0 = document.getElementById("step0");
            const step1 = document.getElementById("step1");
            step0.style.display = "none";
            step1.style.display = "block";
        }
    }

    // void (Promise)
    async function step2() {
        deleteSignatureCrypted();
        if (mySalt === null) {
            mySalt = randomBytes(16);
            localStorage.setItem("saltOf"+nameContact, bytesToBase16(mySalt));
        } else {
            mySalt = base16ToBytes(mySalt);
        }
        if (expectedSignature === null) {
            const signatureCrypted = document.getElementById("signatureInput").value;
            if (signatureCrypted === "") {
                alert("The signature must be given!");
                return;
            }
            const [decryptedSignature, fakePasswordsAsJSON] = (await decryptAsync(signatureCrypted, key)).split("\0");

            fakePasswords = JSON.parse(fakePasswordsAsJSON);
            for(let fakePassword of fakePasswords) {
                fakePassword["passwordHash"] = bytesToBase16(await bytesToKeySaltedBytes(base16ToBytes(fakePassword["passwordHash"]), mySalt));
            }
            localStorage.setItem("fakePasswordsOf"+nameContact, JSON.stringify(fakePasswords));

            expectedSignature = bytesToBase16(await bytesToKeySaltedBytes(base16ToBytes(decryptedSignature), mySalt));
            localStorage.setItem("signatureOf"+nameContact, expectedSignature);
        }
        const step1 = document.getElementById("step1");
        const step2 = document.getElementById("step2");
        step1.style.display = "none";
        step2.style.display = "block";
    }

    // void (Promise)
    async function stepEncrypt() {
        const textInput = document.getElementById("textInput").value;
        const cryptedTextOutput = document.getElementById("cryptedTextOutput");
        cryptedTextOutput.textContent = await encryptAsync(textInput+"\0"+signatureText, key);
        cryptedResultID++;
        const chunkButton = document.getElementById("chunkButton");
        if (cryptedTextOutput.textContent.length > copyChunkSize) {
            chunkButton.style.display = "block";
            chunkButton.textContent = `Copy the ${copyChunkSize} first characters`;
        } else {
            chunkButton.style.display = "none";
        }
    }
    
    // takes : boolean
    // void
    async function stepDecrypt(image = false, forceShowing = false) {
        const cryptedTextInput = document.getElementById("cryptedTextInput").value;
        const textOutput = document.getElementById("textOutput");
        const [decryptedText, signature] = (await decryptAsync(cryptedTextInput, key)).split("\0");
        const sigAsByte = base16ToBytes(signature);
        const given = bytesToBase16(await bytesToKeySaltedBytes(sigAsByte, mySalt));
        let llshow = true;
        if (given !== expectedSignature) {
            llshow = false;
            for(let fakePassword of fakePasswords) {
                if (given === fakePassword["passwordHash"]) {
                    llshow = true;
                    printInfo("signatureError", await decryptAsync(fakePassword["secretMessage"], await bytesToCryptoKey(sigAsByte)));
                    break;
                }
            }
            if (!llshow && !forceShowing) {
                falseSignature();
            }
        } 
        if (llshow || forceShowing) {
            if (image) {
                const bytes = base16ToBytes(decryptedText);
                const format = detectImageFormat(bytes);
                if (format === null) {
                    alert("Error: the crypted message isn't an image!");
                    return;
                }
                const blob = new Blob([bytes], {
                    type: format
                });
                imageUrl = URL.createObjectURL(blob);

                const img = document.createElement("img");
                img.src = imageUrl;
                img.id = "imageOutput";
                img.style.opacity = 0.5;
                img.style.maxWidth = "100%";
                img.style.height = "auto";
            
                textOutput.style.display = "none";
                const imageOverlay = document.getElementById("imageOverlay");
                imageOverlay.insertAdjacentElement("beforebegin", img);

                const timeoutOutput = document.getElementById("timeoutOutput");
                
                let i = 10;

                interval = setInterval(() => {
                    i--;
                    if (i > 0) {
                        timeoutOutput.textContent = `Decrypted Image (${i}s)`;
                    } else {
                        timeoutOutput.textContent = "Decrypted Image is Hidden";
                        img.remove();
                        URL.revokeObjectURL(imageUrl);
                        imageUrl = null;
                        clearInterval(interval);
                        interval = null;
                    }
                }, 1000);
            } else {
                const img = document.getElementById("imageOutput");
                if (img !== null) {
                    img.remove();
                    URL.revokeObjectURL(imageUrl);
                    imageUrl = null;
                }
                textOutput.style.display = "block";
                textOutput.textContent = decryptedText;

                const timeoutOutput = document.getElementById("timeoutOutput");
                
                let i = Math.round(decryptedText.length / divisorOfLength + offsetOfTime);

                if (interval !== null)
                    clearInterval(interval);

                interval = setInterval(() => {
                    i--;
                    if (i > 0) {
                        timeoutOutput.textContent = `Decrypted Message (${i}s)`;
                    } else {
                        timeoutOutput.textContent = "Decrypted Message";
                        textOutput.textContent = "";
                        clearInterval(interval);
                        interval = null;
                    }
                }, 1000);
                timeoutOutput.textContent = "Decrypted Message";
            }

        }
    }

    window.onload = step0;
    window.step1 = step1;
    window.step1_2 = step1_2;
    window.step2 = step2;
    window.stepEncrypt = stepEncrypt;
    window.stepDecrypt = stepDecrypt;
    window.deleteIfOutdated = deleteIfOutdated;
})();

let messagesLength = 0;

// void
function plus() {
    const X = messagesLength++;
    const buttonPlus = document.getElementById("buttonPlus");
    buttonPlus.insertAdjacentHTML("beforebegin", `
        <section class="field-group">
            <label for="messageName${X}">Message Name <span class="optional">(optional)</span></label>
            <input id="messageName${X}" type="text" placeholder="e.g. Forced To Give Password" autocomplete="off">
        </section>
        
        <section class="field-group">
            <label for="fakePassword${X}">Password Associated</label>
            <div class="password-wrap">
                <input id="fakePassword${X}" type="password" placeholder="Enter the fake password" autocomplete="off">
                <button type="button" id="fakePasswordToggle${X}" class="text-button" onclick="togglePassword(${X})" aria-label="Show or hide password">Show</button>
            </div>
        </section>

        <div class="field-group">
            <label for="secretMessageInput${X}">Secret Message</label>
            <textarea id="secretMessageInput${X}" class="message-field" rows="4" placeholder="Write your secret message here..." spellcheck="true"></textarea>
            <p class="field-hint">You can use multiple lines and special characters.</p>
        </div>

        <br>
    `);
}

// takes : bytes array
// returns : string
function hash8(bytes) {
    let h = 0;
    for (let i = 0; i < bytes.length; i++) {
        h = (h * 31 + bytes[i]) & 0xFFFFFF;
    }
    return h.toString(16);
}

// void
function realTogglePassword(idPassword, idToggleButton) {
    const password = document.getElementById(idPassword);
    const toggle = document.getElementById(idToggleButton);

    if (password.type === "password") {
        password.type = "text";
        toggle.textContent = "Hide";
    } else {
        password.type = "password";
        toggle.textContent = "Show";
    }
}

// void
function togglePassword(X = -1) {
    realTogglePassword(X === -1 ? "passwordInput" : "fakePassword"+X, X === -1 ? "passwordToggle" : "fakePasswordToggle"+X);
}

const togglePasswordLoad = () => realTogglePassword("passwordLoad", "passwordToggleLoad");
const togglePasswordSave = () => realTogglePassword("passwordSave", "passwordToggleSave");

let toastTimeout;

// takes : string
// void
function showToast(message) {
    const toast = document.getElementById("toast");

    toast.textContent = message;
    toast.classList.add("show");

    clearTimeout(toastTimeout);

    toastTimeout = setTimeout(() => {
        toast.classList.remove("show");
    }, 2500);
}

// void (Promise)
async function copyA() {
    await navigator.clipboard.writeText(BItoBase36(A));
    showToast("Code copied!");
}

// void (Promise)
async function copyCryptedText() {
    let cryptedTextOutput = document.getElementById("cryptedTextOutput");
    if (cryptedTextOutput.textContent.trim().length === 0) return;
    await navigator.clipboard.writeText(cryptedTextOutput.textContent);
    showToast("Crypted text copied!");
}

let cryptedResultID = 0;
let cryptedResultCurrentID = -1;
var cryptedResultChunkOffset;
const copyChunkSize = 978;
async function copyCryptedTextChunk() {
    let cryptedTextOutput = document.getElementById("cryptedTextOutput");
    if (cryptedTextOutput.textContent.trim().length === 0) return;
    if (cryptedResultCurrentID !== cryptedResultID) {
        cryptedResultChunkOffset = 0;
        cryptedResultCurrentID = cryptedResultID;
    } else if (cryptedResultChunkOffset*copyChunkSize >= cryptedTextOutput.textContent.length) {
        cryptedResultChunkOffset = 0;
    }
    const toCopy = cryptedTextOutput.textContent.substring(cryptedResultChunkOffset*copyChunkSize, cryptedResultChunkOffset*copyChunkSize+copyChunkSize);
    await navigator.clipboard.writeText(toCopy);
    let chunkButton = document.getElementById("chunkButton");
    chunkButton.textContent = `Copy the ${copyChunkSize} first characters (${cryptedResultChunkOffset+1}/${Math.floor(cryptedTextOutput.textContent.length/copyChunkSize)+1})`;
    cryptedResultChunkOffset++;
    showToast(`${toCopy.length} characters copied!`);
}

// void (Promise)
async function copySignature() {
    let signatureOutput = document.getElementById("signatureOutput");
    await navigator.clipboard.writeText(signatureOutput.textContent);
    showToast("Signature copied!");
}

let signatureChunkOffset = 0;
async function copySignatureChunk() {
    let signatureOutput = document.getElementById("signatureOutput");
    if (signatureChunkOffset*copyChunkSize >= signatureOutput.textContent.length) {
        signatureChunkOffset = 0;
    }
    const toCopy = signatureOutput.textContent.substring(signatureChunkOffset*copyChunkSize, signatureChunkOffset*copyChunkSize+copyChunkSize);
    await navigator.clipboard.writeText(toCopy);
    let signatureChunkButton = document.getElementById("signatureChunkButton");
    signatureChunkButton.textContent = `Copy the ${copyChunkSize} first characters (${signatureChunkOffset+1}/${Math.floor(signatureOutput.textContent.length/copyChunkSize)+1})`
    showToast(`${toCopy.length} characters copied!`);
    signatureChunkOffset++;
}

function resetPassword() {
    if (confirm("Are you sure you want to reset the password? You will loose all your contacts' signatures and your saved messages (your contacts will have to create a new contact for you)")) {
        localStorage.clear();
        window.location.reload();
    }
}

function selectFile() {
    const input = document.createElement("input");

    input.type = "file";
    input.accept = "image/jpeg,image/png,image/gif,image/webp";

    input.addEventListener("change", async () => {
        const file = input.files[0];

        if (!file) return;

        await processImageFile(file);
    });

    input.click();
}

async function processImageFile(file) {
    const textInput = document.getElementById("textInput");
    const chunks = new Array(Math.floor(file.size/chunkSize));
    for (let offset = 0, i = 0; offset < file.size; offset += chunkSize, i++) {
        const buffer = new Uint8Array(await file.slice(offset, offset + chunkSize).arrayBuffer());
        chunks[i] = bytesToBase16(buffer);
    }
    textInput.value = chunks.join("");
}

const falseSignature = () => printInfo("signatureError", `invalid signature : the person you're talking to might not be the same person as before (See the <a href="#" onclick="stepDecrypt(false, true);return false;">text</a>/<a href="#" onclick="stepDecrypt(true, true);return false;">image</a> anyway?)`, true);
const knownContact = () => printInfo("knownContact", "the name of the contact was recognised: the signature will be checked at every message");
const newContact = () => printInfo("newContact", "no one named ''"+nameContact+"'' is known yet, you're creating a new contact");

function printInfo(d, m, jsAuth = false) {
    const error = document.getElementById(d);
    if (jsAuth) {
        error.innerHTML = m;
    } else {
        error.textContent = m;
    }
    error.classList.add("visible");
    error.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

const element = document.getElementById('textOutput');

['copy', 'cut', 'contextmenu'].forEach(event => {
    element.addEventListener(event, e => e.preventDefault());
});

function hideSensibleInformation() {
    const passwordInput = document.getElementById("passwordInput");
    if (passwordInput !== null) {
        passwordInput.value = "";
    }
    const textOutput = document.getElementById("textOutput");
    textOutput.textContent = "";
    const img = document.getElementById("imageOutput");
    if (img !== null) {
        img.remove();
        URL.revokeObjectURL(imageUrl);
        imageUrl = null;
    }
    const textInput = document.getElementById("textInput");
    if (textInput.value.length < minCharBigMessage) {
        textInput.value = "";
    }
    if (interval !== null) {
        clearInterval(interval);
        interval = null;
        const timeoutOutput = document.getElementById("timeoutOutput");
        timeoutOutput.textContent = "Decrypted Message";
        textOutput.style.display = "block";
    }
}

document.addEventListener("blur", hideSensibleInformation);
document.addEventListener("focus", deleteIfOutdated);
document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") {
        hideSensibleInformation();
    } else {
        deleteIfOutdated();
    }
});

function showSuggestions(idOfSuggestion, suggestions, input) {
    const suggestionsDoc = document.getElementById(idOfSuggestion);

    const suggestion = input.value.toLowerCase().trim();
    const matches = suggestions.filter(item =>
        item.toLowerCase().includes(suggestion)
    );

    suggestionsDoc.innerHTML = "";

    if (!input.matches(":focus") || matches.length === 0 || matches.indexOf(suggestion) !== -1 || suggestion === "") {
        suggestionsDoc.classList.remove("active");
        return;
    }

    for(let match of matches) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "suggestion";
        button.textContent = match;
        button.addEventListener("mousedown", event => {
            event.preventDefault();
            input.value = match;
            suggestionsDoc.classList.remove("active");
            input.focus();
        });

        suggestionsDoc.appendChild(button);
    };

    suggestionsDoc.classList.add("active");
}

const contactNames = Object.keys(localStorage).filter(e => e.startsWith("signatureOf")).map(e => e.substring("signatureOf".length));
const nameInput = document.getElementById("nameInput");

nameInput.addEventListener("input", () => showSuggestions("contactSuggestions", contactNames, nameInput));
nameInput.addEventListener("focus", () => showSuggestions("contactSuggestions", contactNames, nameInput));
nameInput.addEventListener("blur", () => {
    document.getElementById("contactSuggestions").classList.remove("active");
});

if (localStorage.getItem("savedMessages") === null) {
    localStorage.setItem("savedMessages", "[]");
}

const getMessageNames = () => JSON.parse(localStorage.getItem("savedMessages")).map(x => x.name);
const messageNameLoad = document.getElementById("messageNameLoad");

messageNameLoad.addEventListener("input", () => showSuggestions("messageNameSuggestions", getMessageNames(), messageNameLoad));
messageNameLoad.addEventListener("focus", () => showSuggestions("messageNameSuggestions", getMessageNames(), messageNameLoad));
messageNameLoad.addEventListener("blur", () => {
    document.getElementById("messageNameSuggestions").classList.remove("active");
});

function downloadFile() {
    const blob = new Blob([document.getElementById("cryptedTextOutput").textContent], {
        type: "text/plain;charset=ascii"
    });

    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");
    link.href = url;
    link.download = "encrypted_message.txt";

    document.body.appendChild(link);
    link.click();
    link.remove();

    URL.revokeObjectURL(url);
}

function fillFromFile() {
    const input = document.createElement("input");

    input.type = "file";
    input.accept = ".txt";

    input.addEventListener("change", async () => {
        const file = input.files[0];

        if (!file) return;

        await fillFrom(file);
    });

    input.click();    
}

async function fillFrom(file) {
    document.getElementById("cryptedTextInput").value = await file.text();
}

var messageSaved;

function saveMessage1() {
    const step2 = document.getElementById("step2");
    const step3 = document.getElementById("step3");
    step2.style.display = "none";
    step3.style.display = "block";
    messageSaved = document.getElementById("textInput").value;
}

async function saveMessage2() {
    const messageNameSave = document.getElementById("messageNameSave").value;
    let passwordSave = document.getElementById("passwordSave");
    const toSave = await encryptAsync(messageSaved, await bytesToCryptoKey(textToBytes(passwordSave.value)));
    // security
    passwordSave.value = "";
    passwordSave = null;
    messageSaved = null;
    //
    const existingSavedMessages = JSON.parse(localStorage.getItem("savedMessages"));
    existingSavedMessages.push(
        {
            name:messageNameSave,
            value:toSave
        }
    );
    localStorage.setItem("savedMessages", JSON.stringify(existingSavedMessages));
    const step2 = document.getElementById("step2");
    const step3 = document.getElementById("step3");
    step2.style.display = "block";
    step3.style.display = "none";    
}

function loadMessage1() {
    const step2 = document.getElementById("step2");
    const step4 = document.getElementById("step4");
    step2.style.display = "none";
    step4.style.display = "block";
}

async function loadMessage2() {
    let passwordLoad = document.getElementById("passwordLoad");
    const existingSavedMessages = JSON.parse(localStorage.getItem("savedMessages"));
    for(let existingSavedMessage of existingSavedMessages) {
        if (existingSavedMessage.name === messageNameLoad.value) {
            const decryptedText = await decryptAsync(existingSavedMessage.value, await bytesToCryptoKey(textToBytes(passwordLoad.value)), true);
            // security
            passwordLoad.value = "";
            passwordLoad = null;
            //
            if (decryptedText === null) {
                printInfo("passwordLoadError", "Password is incorrect!");
                return;
            }
            const step2 = document.getElementById("step2");
            const step4 = document.getElementById("step4");
            step2.style.display = "block";
            step4.style.display = "none";
            const textInput = document.getElementById("textInput");
            textInput.value = decryptedText;
            return;
        }
    }
    printInfo("passwordLoadError", "No message is named like this!");
}

function deleteMessage() {
    let passwordLoad = document.getElementById("passwordLoad");
    passwordLoad.value = "";
    passwordLoad = null;
    const existingSavedMessages = JSON.parse(localStorage.getItem("savedMessages"));
    for(let i = 0; i < existingSavedMessages.length; i++) {
        if (existingSavedMessages[i].name === messageNameLoad.value) {
            existingSavedMessages.splice(i, 1);
            localStorage.setItem("savedMessages", JSON.stringify(existingSavedMessages));
            const step2 = document.getElementById("step2");
            const step4 = document.getElementById("step4");
            step2.style.display = "block";
            step4.style.display = "none";
            return;
        }
    }
    printInfo("passwordLoadError", "No message is named like this!");
}

function clearMessages() {
    let passwordLoad = document.getElementById("passwordLoad");
    passwordLoad.value = "";
    passwordLoad = null;
    localStorage.setItem("savedMessages", "[]");
    const step2 = document.getElementById("step2");
    const step4 = document.getElementById("step4");
    step2.style.display = "block";
    step4.style.display = "none";
}

function backFrom(stepID) {
    let passwordLoad = document.getElementById("passwordLoad");
    passwordLoad.value = "";
    passwordLoad = null;
    const step2 = document.getElementById("step2");
    const stepX = document.getElementById("step"+stepID);
    step2.style.display = "block";
    stepX.style.display = "none";
}

function authorizeDrop(id, func) {
    const doc = document.getElementById(id);
    doc.addEventListener("dragover", (event) => {
        event.preventDefault();
    });

    doc.addEventListener("drop", async (event) => {
        event.preventDefault();
        const files = event.dataTransfer.files;

        if (files.length > 0) {
            const file = files[0];
            await func(file);
        }
    });
}

authorizeDrop("textInput", processImageFile);
authorizeDrop("cryptedTextInput", fillFrom);

document.getElementById("textInput").addEventListener("paste", async (event) => {
    const items = event.clipboardData.items;

    for (const item of items) {
        if (item.type.startsWith("image/")) {
            const blob = item.getAsFile();

            if (!blob) continue;

            const bytes = new Uint8Array(
                await blob.arrayBuffer()
            );

            document.getElementById("textInput").value = bytesToBase16(bytes); 
        }
    }
});
