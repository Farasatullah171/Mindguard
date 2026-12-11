// MindGuard - Smart Scam & Fraud Awareness System
// First Semester BS Software Engineering - C++ console project
//
// STEP 1: Menu, input validation and disclaimer
// STEP 2: Structures and keyword table
// STEP 3: Message analyzer (lowercase, whole-word matching, link detection)
// STEP 4: Risk score, LOW/MEDIUM/HIGH level and scam category
// STEP 5: Risk explanation and safety recommendations
// STEP 6: File-based analysis history (history.txt)
// STEP 7: Awareness quiz and safety tips
//
// HOW TO COMPILE AND RUN (VS Code terminal):
//   g++ -std=c++11 -Wall -Wextra mindguard.cpp -o mindguard
//   ./mindguard            (on Windows: mindguard.exe)
//
// NOTE: MindGuard is an educational, rule-based warning tool.
// It does NOT guarantee fraud detection.

#include <iostream>
#include <iomanip>
#include <fstream>
#include <string>
using namespace std;

// ---------- Constants ----------

// While developing, the keyword table is printed at startup.
// Set this to false before final submission.
const bool DEBUG_MODE = false;

// Scam categories. The number is the position inside categoryNames[].
const int NUM_CATEGORIES = 6;
const int CAT_BANKING  = 0;
const int CAT_PRIZE    = 1;
const int CAT_JOB      = 2;
const int CAT_DELIVERY = 3;
const int CAT_INVEST   = 4;
const int CAT_UNKNOWN  = 5;

const string categoryNames[NUM_CATEGORIES] = {
    "Banking/OTP",
    "Prize/Lottery",
    "Fake Job",
    "Delivery/Payment",
    "Investment",
    "Unknown"
};

// Kinds of keywords.
// URGENT = pressure words ("urgent", "today"). They add points but do not
//          vote for a scam category.
// SECRET = private details ("otp", "pin"). A secret word together with an
//          urgent word triggers an extra bonus (added in Step 4).
const int KIND_NORMAL = 0;
const int KIND_URGENT = 1;
const int KIND_SECRET = 2;

// ---------- Structures ----------

// One suspicious word or phrase and what it is worth.
struct Keyword {
    string phrase;     // always lowercase, for example "bank account"
    int category;      // which scam category it points to (CAT_...)
    int points;        // how many risk points it adds
    int kind;          // KIND_NORMAL, KIND_URGENT or KIND_SECRET
};

// Everything we learn from analyzing one message.
// Each keyword can match only once, so 50 is always enough for our 47 keywords.
const int MAX_MATCHES = 50;

struct Result {
    string message;                   // the original message
    string matchedPhrases[MAX_MATCHES];   // keywords found in the message
    int matchedPoints[MAX_MATCHES];       // points each keyword added
    int matchCount;                   // how many keywords were found
    bool hasLink;                     // true if a web link was found
    bool hasUrgent;                   // true if an urgent word was found
    bool hasSecret;                   // true if a secret word (otp, pin...) was found
    int categoryPoints[NUM_CATEGORIES];   // points collected by each category
    int linkBonus;                    // 15 if a link was found, otherwise 0
    int comboBonus;                   // 15 if secret + urgent were both found
    int category;                     // detected category (CAT_...)
    int score;                        // risk score 0-100
    string level;                     // "LOW", "MEDIUM" or "HIGH"
};

// ---------- Keyword table ----------
// Format: { phrase, category, points, kind }
// Phrases must be written in lowercase because messages are converted to
// lowercase before matching (Step 3).

const Keyword keywordTable[] = {
    // Banking / OTP
    {"bank account",         CAT_BANKING,  10, KIND_NORMAL},
    {"blocked",              CAT_BANKING,  15, KIND_NORMAL},
    {"suspended",            CAT_BANKING,  15, KIND_NORMAL},
    {"verify your account",  CAT_BANKING,  20, KIND_NORMAL},
    {"update your kyc",      CAT_BANKING,  20, KIND_NORMAL},
    {"card number",          CAT_BANKING,  20, KIND_NORMAL},
    {"atm card",             CAT_BANKING,  10, KIND_NORMAL},
    {"otp",                  CAT_BANKING,  25, KIND_SECRET},
    {"pin",                  CAT_BANKING,  25, KIND_SECRET},
    {"password",             CAT_BANKING,  25, KIND_SECRET},
    {"cvv",                  CAT_BANKING,  25, KIND_SECRET},

    // Prize / Lottery
    {"congratulations",      CAT_PRIZE,    15, KIND_NORMAL},
    {"you have won",         CAT_PRIZE,    25, KIND_NORMAL},
    {"winner",               CAT_PRIZE,    15, KIND_NORMAL},
    {"lottery",              CAT_PRIZE,    25, KIND_NORMAL},
    {"prize",                CAT_PRIZE,    20, KIND_NORMAL},
    {"lucky draw",           CAT_PRIZE,    20, KIND_NORMAL},
    {"free gift",            CAT_PRIZE,    15, KIND_NORMAL},
    {"claim your",           CAT_PRIZE,    15, KIND_NORMAL},

    // Fake Job
    {"work from home",       CAT_JOB,      15, KIND_NORMAL},
    {"earn per day",         CAT_JOB,      25, KIND_NORMAL},
    {"easy money",           CAT_JOB,      25, KIND_NORMAL},
    {"no experience",        CAT_JOB,      15, KIND_NORMAL},
    {"registration fee",     CAT_JOB,      25, KIND_NORMAL},
    {"job offer",            CAT_JOB,      10, KIND_NORMAL},
    {"part time job",        CAT_JOB,      10, KIND_NORMAL},

    // Delivery / Payment
    {"parcel",               CAT_DELIVERY, 10, KIND_NORMAL},
    {"package",              CAT_DELIVERY, 10, KIND_NORMAL},
    {"courier",              CAT_DELIVERY, 10, KIND_NORMAL},
    {"delivery fee",         CAT_DELIVERY, 20, KIND_NORMAL},
    {"customs fee",          CAT_DELIVERY, 20, KIND_NORMAL},
    {"failed delivery",      CAT_DELIVERY, 15, KIND_NORMAL},

    // Investment
    {"guaranteed profit",    CAT_INVEST,   25, KIND_NORMAL},
    {"double your money",    CAT_INVEST,   25, KIND_NORMAL},
    {"risk free",            CAT_INVEST,   20, KIND_NORMAL},
    {"high returns",         CAT_INVEST,   20, KIND_NORMAL},
    {"crypto",               CAT_INVEST,   10, KIND_NORMAL},
    {"bitcoin",              CAT_INVEST,   10, KIND_NORMAL},
    {"forex",                CAT_INVEST,   10, KIND_NORMAL},

    // Urgency / pressure words (no category of their own)
    {"urgent",               CAT_UNKNOWN,  15, KIND_URGENT},
    {"immediately",          CAT_UNKNOWN,  15, KIND_URGENT},
    {"act now",              CAT_UNKNOWN,  15, KIND_URGENT},
    {"final warning",        CAT_UNKNOWN,  15, KIND_URGENT},
    {"last chance",          CAT_UNKNOWN,  15, KIND_URGENT},
    {"within 24 hours",      CAT_UNKNOWN,  15, KIND_URGENT},
    {"expires",              CAT_UNKNOWN,  10, KIND_URGENT},
    {"today",                CAT_UNKNOWN,  10, KIND_URGENT}
};

// The compiler counts the entries for us: total size / size of one entry.
const int NUM_KEYWORDS = sizeof(keywordTable) / sizeof(keywordTable[0]);

// ---------- Global data ----------
// Remembers the last analysis so options 2 and 3 can use it.
Result lastResult = {};
bool hasAnalyzed = false;

// ---------- Display functions ----------

void showDisclaimer() {
    cout << "==============================================================\n";
    cout << "   MINDGUARD - Smart Scam & Fraud Awareness System (Final Version)\n";
    cout << "==============================================================\n";
    cout << "IMPORTANT: This is an EDUCATIONAL, rule-based warning tool.\n";
    cout << "It does NOT guarantee fraud detection. A LOW score does not\n";
    cout << "mean a message is safe, and a HIGH score does not prove it is\n";
    cout << "a scam. Never type a real OTP, PIN or password into this program.\n";
    cout << "==============================================================\n";
}

void showMenu() {
    cout << "\n------------------- MAIN MENU -------------------\n";
    cout << "1. Analyze Message\n";
    cout << "2. Detect Scam Category\n";
    cout << "3. View Risk Explanation\n";
    cout << "4. View History\n";
    cout << "5. Awareness Quiz\n";
    cout << "6. Safety Tips\n";
    cout << "7. Exit\n";
    cout << "-------------------------------------------------\n";
}

// Converts a category number into its name, for example 0 -> "Banking/OTP".
string getCategoryName(int category) {
    if (category >= 0 && category < NUM_CATEGORIES) {
        return categoryNames[category];
    }
    return "Unknown";
}

string getKindName(int kind) {
    if (kind == KIND_URGENT) return "urgent";
    if (kind == KIND_SECRET) return "secret";
    return "normal";
}

// Developer helper: prints the whole keyword table.
void showKeywordTable() {
    cout << "\n[DEBUG] Keyword table (" << NUM_KEYWORDS << " entries)\n";
    cout << left << setw(4) << "No." << setw(22) << "Phrase"
         << setw(18) << "Category" << setw(8) << "Points" << "Kind\n";
    cout << "--------------------------------------------------------------\n";

    for (int i = 0; i < NUM_KEYWORDS; i++) {
        cout << left << setw(4) << (i + 1)
             << setw(22) << keywordTable[i].phrase
             << setw(18) << getCategoryName(keywordTable[i].category)
             << setw(8) << keywordTable[i].points
             << getKindName(keywordTable[i].kind) << "\n";
    }
}

// ---------- Input functions ----------

// Reads the menu choice as text, so letters or empty input cannot break the program.
// Returns 1-7 for a valid choice, 0 for an invalid one.
int getMenuChoice() {
    string input;
    cout << "Enter your choice (1-7): ";

    if (!getline(cin, input)) {
        return 7;   // input has ended (for example Ctrl+Z), so exit safely
    }

    if (input.length() == 1 && input[0] >= '1' && input[0] <= '7') {
        return input[0] - '0';   // converts the character '3' to the number 3
    }
    return 0;
}

// Returns true if the text is empty or contains only spaces/tabs.
bool isEmptyMessage(string text) {
    for (size_t i = 0; i < text.length(); i++) {
        if (text[i] != ' ' && text[i] != '\t') {
            return false;   // found a real character
        }
    }
    return true;
}

string readMessage() {
    string message;
    cout << "\nPaste or type the message to check:\n> ";
    getline(cin, message);
    return message;
}

// ---------- Analyzer functions ----------

// Returns a copy of the text with every capital letter made lowercase,
// so "URGENT" and "Urgent" both become "urgent".
string toLowerCase(string text) {
    for (size_t i = 0; i < text.length(); i++) {
        if (text[i] >= 'A' && text[i] <= 'Z') {
            text[i] = text[i] + 32;   // 'A' is 65 and 'a' is 97, a difference of 32
        }
    }
    return text;
}

// True if the character is a letter or a digit (part of a word).
bool isWordCharacter(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

// True if the phrase appears in the text as a WHOLE word or phrase.
// Example: "pin" is found in "enter your pin." but NOT in "shopping".
// Both text and phrase must already be lowercase.
bool containsWholeWord(string text, string phrase) {
    size_t position = text.find(phrase);

    while (position != string::npos) {
        bool startOk = (position == 0) || !isWordCharacter(text[position - 1]);

        size_t endPosition = position + phrase.length();
        bool endOk = (endPosition >= text.length()) || !isWordCharacter(text[endPosition]);

        if (startOk && endOk) {
            return true;
        }
        position = text.find(phrase, position + 1);   // look for the next occurrence
    }
    return false;
}

// True if the (lowercase) text looks like it contains a web link.
bool containsLink(string text) {
    const string linkParts[] = {"http", "www.", "bit.ly", ".com", ".net", ".org", ".xyz"};
    const int numParts = 7;

    for (int i = 0; i < numParts; i++) {
        if (text.find(linkParts[i]) != string::npos) {
            return true;
        }
    }
    return false;
}

// Adds up the points and decides the score, level and category.
// Scoring rules:
//   1. every matched keyword adds its points (once)
//   2. a web link adds 15
//   3. a secret word (otp, pin...) together with an urgent word adds 15
//   4. the total is never more than 100
Result calculateRisk(Result result) {
    const int LINK_BONUS = 15;
    const int COMBO_BONUS = 15;

    int total = 0;
    for (int i = 0; i < result.matchCount; i++) {
        total = total + result.matchedPoints[i];
    }

    result.linkBonus = 0;
    if (result.hasLink) {
        result.linkBonus = LINK_BONUS;
    }

    result.comboBonus = 0;
    if (result.hasSecret && result.hasUrgent) {
        result.comboBonus = COMBO_BONUS;
    }

    total = total + result.linkBonus + result.comboBonus;

    if (total > 100) {
        total = 100;
    }
    result.score = total;

    // Level: 0-29 LOW, 30-59 MEDIUM, 60-100 HIGH
    if (result.score >= 60) {
        result.level = "HIGH";
    } else if (result.score >= 30) {
        result.level = "MEDIUM";
    } else {
        result.level = "LOW";
    }

    // Category: the one with the most points. The first one wins a tie.
    // The Unknown category is used when no category collected any points.
    int bestCategory = CAT_UNKNOWN;
    int bestPoints = 0;
    for (int c = 0; c < CAT_UNKNOWN; c++) {
        if (result.categoryPoints[c] > bestPoints) {
            bestPoints = result.categoryPoints[c];
            bestCategory = c;
        }
    }
    result.category = bestCategory;

    return result;
}

// Checks one message against the keyword table and fills a Result.
Result analyzeText(string message) {
    Result result = {};            // starts with all numbers at 0 and false
    result.message = message;
    result.category = CAT_UNKNOWN;
    result.level = "LOW";

    string lowerMessage = toLowerCase(message);

    for (int i = 0; i < NUM_KEYWORDS; i++) {
        if (containsWholeWord(lowerMessage, keywordTable[i].phrase)) {
            result.matchedPhrases[result.matchCount] = keywordTable[i].phrase;
            result.matchedPoints[result.matchCount] = keywordTable[i].points;
            result.matchCount++;

            // remember what kind of keyword it was
            if (keywordTable[i].kind == KIND_URGENT) {
                result.hasUrgent = true;
            } else {
                // urgent words do not vote for a scam category
                result.categoryPoints[keywordTable[i].category] += keywordTable[i].points;
            }
            if (keywordTable[i].kind == KIND_SECRET) {
                result.hasSecret = true;
            }
        }
    }

    result.hasLink = containsLink(lowerMessage);

    return calculateRisk(result);
}

// ---------- Explanations and recommendations (Step 5) ----------

// Why each category was suggested (same order as categoryNames[]).
const string categoryReasons[NUM_CATEGORIES] = {
    "Banking scams pretend to be your bank and try to steal your OTP, PIN, password or card details.",
    "Prize scams say you won something, then ask for a fee or personal details to 'claim' it.",
    "Fake job scams promise easy money and ask for a registration fee or personal documents.",
    "Delivery scams say a parcel is waiting and ask you to pay a small fee on a fake link.",
    "Investment scams promise guaranteed or very high profits with no risk.",
    "No category-specific scam words were found."
};

// Extra advice for each category (same order as categoryNames[]).
const string categoryAdvice[NUM_CATEGORIES] = {
    "Banks never ask for your OTP, PIN or password. Call the number on the back of your card.",
    "You cannot win a contest you never entered. Never pay a fee to receive a prize.",
    "Real employers do not charge fees. Research the company before sharing any documents.",
    "Check the parcel only on the official courier website or app, not through message links.",
    "If it sounds too good to be true, it is. Check that the company is registered and licensed."
};

// Prints the raw total (before the cap of 100) so the explanation adds up.
int getRawTotal(Result result) {
    int total = result.linkBonus + result.comboBonus;
    for (int i = 0; i < result.matchCount; i++) {
        total = total + result.matchedPoints[i];
    }
    return total;
}

// Option 3: explains HOW the score was calculated.
void showExplanation(Result result) {
    cout << "\n------------- RISK EXPLANATION -------------\n";
    cout << "Message: \"" << result.message << "\"\n\n";

    cout << "How the score was calculated:\n";
    if (result.matchCount == 0) {
        cout << "  - No suspicious keywords were found (0 points).\n";
    }
    for (int i = 0; i < result.matchCount; i++) {
        cout << "  - Keyword \"" << result.matchedPhrases[i] << "\": +"
             << result.matchedPoints[i] << " points\n";
    }
    if (result.linkBonus > 0) {
        cout << "  - The message contains a web link: +" << result.linkBonus << " points\n";
    }
    if (result.comboBonus > 0) {
        cout << "  - It asks for a secret (OTP/PIN/password) AND creates urgency: +"
             << result.comboBonus << " points\n";
    }

    int rawTotal = getRawTotal(result);
    cout << "  Total: " << rawTotal << " points";
    if (rawTotal > 100) {
        cout << " (limited to the maximum of 100)";
    }
    cout << "\n\n";

    cout << "Risk level: " << result.level << " (score " << result.score << ")\n";
    if (result.level == "HIGH") {
        cout << "  HIGH (60-100): many warning signs together. Treat it as dangerous.\n";
    } else if (result.level == "MEDIUM") {
        cout << "  MEDIUM (30-59): some warning signs. Be careful and verify it.\n";
    } else {
        cout << "  LOW (0-29): few or no warning signs found. This does NOT prove it is safe.\n";
    }

    cout << "\nPossible category: " << getCategoryName(result.category) << "\n";
    cout << "  " << categoryReasons[result.category] << "\n";

    cout << "\nLimitations: this tool only matches words. It cannot understand meaning,\n";
    cout << "so it can be wrong in both directions. It is not guaranteed fraud detection.\n";
    cout << "--------------------------------------------\n";
}

// Prints safety recommendations based on the level and the category.
void showRecommendations(Result result) {
    cout << "\nSAFETY RECOMMENDATIONS:\n";

    if (result.level == "HIGH") {
        cout << "  1. Do NOT reply, click any link, or call any number in the message.\n";
        cout << "  2. Never share your OTP, PIN, password or card details.\n";
        cout << "  3. Block the sender and report the message to your bank or the authorities.\n";
    } else if (result.level == "MEDIUM") {
        cout << "  1. Do not click links or reply until you have checked the sender.\n";
        cout << "  2. Contact the company using its official website or phone number.\n";
        cout << "  3. Ask a family member or friend if you are not sure.\n";
    } else {
        cout << "  1. No strong warning signs were found, but stay careful.\n";
        cout << "  2. If the sender is unknown or something feels wrong, verify it first.\n";
    }

    if (result.category != CAT_UNKNOWN) {
        cout << "  Tip: " << categoryAdvice[result.category] << "\n";
    }
}

// Prints the full result: keywords, score, level, category.
void showResult(Result result) {
    cout << "\n------------- ANALYSIS RESULT -------------\n";

    if (result.matchCount == 0) {
        cout << "No suspicious keywords found.\n";
    } else {
        cout << "Suspicious keywords found (" << result.matchCount << "):\n";
        for (int i = 0; i < result.matchCount; i++) {
            cout << "  - \"" << result.matchedPhrases[i] << "\"  (+"
                 << result.matchedPoints[i] << " points)\n";
        }
    }

    cout << "Web link detected: " << (result.hasLink ? "YES" : "NO");
    if (result.linkBonus > 0) {
        cout << "  (+" << result.linkBonus << " points)";
    }
    cout << "\n";

    if (result.comboBonus > 0) {
        cout << "Secret + urgency combination: YES  (+" << result.comboBonus << " points)\n";
    }

    cout << "-------------------------------------------\n";
    cout << "RISK SCORE : " << result.score << " / 100\n";
    cout << "RISK LEVEL : " << result.level << "\n";
    cout << "CATEGORY   : " << getCategoryName(result.category) << "\n";
    cout << "-------------------------------------------\n";

    showRecommendations(result);

    cout << "\nUse option 3 to see why this score was given.\n";
    cout << "Reminder: this is an educational tool, not guaranteed fraud detection.\n";
}

// ---------- History functions (Step 6) ----------

const string HISTORY_FILE = "history.txt";

// Adds one line to the end of history.txt (the file is created if missing).
// Format:  score|level|category|message
bool saveToHistory(Result result) {
    ofstream file(HISTORY_FILE.c_str(), ios::app);   // ios::app = add to the end
    if (!file) {
        return false;   // the file could not be opened
    }
    file << result.score << "|" << result.level << "|"
         << getCategoryName(result.category) << "|" << result.message << "\n";
    file.close();
    return true;
}

// Option 4: reads history.txt and prints every saved line.
void viewHistory() {
    ifstream file(HISTORY_FILE.c_str());
    if (!file) {
        cout << "\nNo history found yet. Analyze a message first using option 1.\n";
        return;
    }

    cout << "\n------------------- ANALYSIS HISTORY -------------------\n";
    string line;
    int count = 0;

    while (getline(file, line)) {
        if (line.empty()) {
            continue;   // skip blank lines
        }

        // split the line at the '|' symbols
        size_t p1 = line.find('|');
        size_t p2 = (p1 == string::npos) ? string::npos : line.find('|', p1 + 1);
        size_t p3 = (p2 == string::npos) ? string::npos : line.find('|', p2 + 1);

        if (p3 == string::npos) {
            continue;   // damaged line, ignore it
        }

        count++;
        cout << count << ". Score: " << line.substr(0, p1)
             << " | Level: " << line.substr(p1 + 1, p2 - p1 - 1)
             << " | Category: " << line.substr(p2 + 1, p3 - p2 - 1) << "\n";
        cout << "   Message: " << line.substr(p3 + 1) << "\n";
    }
    file.close();

    if (count == 0) {
        cout << "The history file is empty.\n";
    } else {
        cout << "--------------------------------------------------------\n";
        cout << "Total saved analyses: " << count << "\n";
    }
}

// ---------- Menu option handlers ----------

void analyzeMessage() {
    string message = readMessage();

    if (isEmptyMessage(message)) {
        cout << "\nMessage cannot be empty. Please try again.\n";
        return;
    }

    lastResult = analyzeText(message);   // remember it for options 2 and 3
    hasAnalyzed = true;
    showResult(lastResult);

    if (saveToHistory(lastResult)) {
        cout << "(Result saved to " << HISTORY_FILE << ")\n";
    } else {
        cout << "(Warning: could not save to " << HISTORY_FILE << ")\n";
    }
}

void detectCategory() {
    if (!hasAnalyzed) {
        cout << "\nPlease analyze a message first using option 1.\n";
        return;
    }
    cout << "\n------------- SCAM CATEGORY -------------\n";
    cout << "Possible category: " << getCategoryName(lastResult.category) << "\n";

    if (lastResult.category == CAT_UNKNOWN) {
        cout << "No category-specific keywords were found in the last message.\n";
    } else {
        cout << "Points collected by each category:\n";
        for (int c = 0; c < CAT_UNKNOWN; c++) {
            if (lastResult.categoryPoints[c] > 0) {
                cout << "  - " << getCategoryName(c) << ": "
                     << lastResult.categoryPoints[c] << " points\n";
            }
        }
    }
    cout << "-----------------------------------------\n";
    cout << "This is only a possible category, not a confirmed one.\n";
}

void viewExplanation() {
    if (!hasAnalyzed) {
        cout << "\nPlease analyze a message first using option 1.\n";
        return;
    }
    showExplanation(lastResult);
}

// ---------- Awareness quiz and safety tips (Step 7) ----------

struct QuizQuestion {
    string question;
    string options[3];
    int correct;            // 1, 2 or 3
    string explanation;
};

const int NUM_QUESTIONS = 5;

const QuizQuestion quizQuestions[NUM_QUESTIONS] = {
    {"A message from your 'bank' asks you to send your OTP to unblock your account. What should you do?",
     {"Send the OTP quickly so the account is not blocked",
      "Never share it, and call the bank using the number on your card",
      "Reply and ask them to confirm who they are"},
     2,
     "Banks never ask for your OTP. Anyone who asks for it is trying to steal from you."},

    {"You get a message saying 'Congratulations! You won a lottery. Pay a small fee to claim your prize.' This is most likely:",
     {"A real prize", "A scam", "A bank notice"},
     2,
     "You cannot win a lottery you never entered, and real prizes never need an upfront fee."},

    {"Which of these is a warning sign of a scam message?",
     {"Urgent pressure such as 'act now' or 'final warning'",
      "A message from a friend you know about a normal plan",
      "A message that does not contain any link"},
     1,
     "Scammers create pressure so you act before you think."},

    {"A courier message says your parcel is held and asks you to pay a fee through a link. The safest action is:",
     {"Click the link and pay quickly",
      "Forward the link to your friends",
      "Check the parcel on the official courier website or app"},
     3,
     "Always use the official website or app, never the link inside an unexpected message."},

    {"An online job says 'Earn a lot per day from home, no experience, pay a registration fee'. What is the best response?",
     {"Pay the fee, it is a small amount",
      "Ignore it, real employers do not charge you to hire you",
      "Send your ID card copy to apply"},
     2,
     "Asking for a fee is the classic sign of a fake job offer."}
};

// Asks for 1, 2 or 3 and keeps asking until the answer is valid.
// Returns 0 if the input has ended.
int readAnswer() {
    string input;
    while (true) {
        cout << "Your answer (1-3): ";
        if (!getline(cin, input)) {
            return 0;
        }
        if (input.length() == 1 && input[0] >= '1' && input[0] <= '3') {
            return input[0] - '0';
        }
        cout << "Please type 1, 2 or 3.\n";
    }
}

void runQuiz() {
    int score = 0;

    cout << "\n------------------ AWARENESS QUIZ ------------------\n";
    cout << "Answer " << NUM_QUESTIONS << " questions. Type 1, 2 or 3 for each.\n";

    for (int i = 0; i < NUM_QUESTIONS; i++) {
        cout << "\nQuestion " << (i + 1) << " of " << NUM_QUESTIONS << ":\n";
        cout << quizQuestions[i].question << "\n";
        for (int j = 0; j < 3; j++) {
            cout << "  " << (j + 1) << ". " << quizQuestions[i].options[j] << "\n";
        }

        int answer = readAnswer();
        if (answer == 0) {
            cout << "\nQuiz stopped.\n";
            return;
        }

        if (answer == quizQuestions[i].correct) {
            cout << "Correct! ";
            score++;
        } else {
            cout << "Not correct. The right answer is " << quizQuestions[i].correct << ". ";
        }
        cout << quizQuestions[i].explanation << "\n";
    }

    cout << "\n----------------------------------------------------\n";
    cout << "Your score: " << score << " out of " << NUM_QUESTIONS << "\n";
    if (score == NUM_QUESTIONS) {
        cout << "Excellent! You are well prepared against scams.\n";
    } else if (score >= 3) {
        cout << "Good. Read the safety tips (option 6) to improve further.\n";
    } else {
        cout << "Keep learning. Read the safety tips (option 6) and try again.\n";
    }
}

void showSafetyTips() {
    const int NUM_TIPS = 10;
    const string tips[NUM_TIPS] = {
        "Never share your OTP, PIN, password or CVV with anyone, even if they say they are from the bank.",
        "Do not click links in unexpected messages. Open the official website or app yourself.",
        "Be careful when a message creates pressure: 'urgent', 'act now', 'final warning'.",
        "If it sounds too good to be true (free prize, easy money, guaranteed profit), it is probably a scam.",
        "Real jobs, banks and couriers do not ask you to pay a fee through a message link.",
        "Check the sender. Look for spelling mistakes and unusual phone numbers or email addresses.",
        "When unsure, contact the company using the number on its official website or your card.",
        "Do not send photos of your ID card, bank card or documents to strangers.",
        "Talk to family or friends before you act. A second opinion can stop a scam.",
        "Report scam messages to your bank or the authorities, and block the sender."
    };

    cout << "\n------------------- SAFETY TIPS -------------------\n";
    for (int i = 0; i < NUM_TIPS; i++) {
        cout << (i + 1) << ". " << tips[i] << "\n";
    }
    cout << "----------------------------------------------------\n";
}

// ---------- Main program ----------

int main() {
    int choice = 0;

    showDisclaimer();

    if (DEBUG_MODE) {
        showKeywordTable();
    }

    while (choice != 7) {
        showMenu();
        choice = getMenuChoice();

        switch (choice) {
            case 1: analyzeMessage();   break;
            case 2: detectCategory();   break;
            case 3: viewExplanation();  break;
            case 4: viewHistory();      break;
            case 5: runQuiz();          break;
            case 6: showSafetyTips();   break;
            case 7:
                cout << "\nStay alert and stay safe. Goodbye!\n";
                break;
            default:
                cout << "\nInvalid choice. Please enter a number from 1 to 7.\n";
        }
    }

    return 0;
}
