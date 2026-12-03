
const analyzeBtn = document.getElementById("analyzeBtn");

const clearBtn = document.getElementById("clearBtn");

const emailText = document.getElementById("emailText");

const resultBox = document.getElementById("result");

const verdictElement = document.getElementById("verdict");

const scoreElement = document.getElementById("score");

const reasonsElement = document.getElementById("reasons");

const progressBar = document.getElementById("progressBar");


// Analyze email button

analyzeBtn.addEventListener("click", function () {

    const email = emailText.value.trim();

    if (!email) {

        alert("Please paste an email before analyzing.");

        return;

    }


    // Run detection engine

    const result = analyzeEmail(email);


    // Display results

    resultBox.classList.remove("hidden");

    verdictElement.textContent = result.verdict;

    verdictElement.className = result.riskLevel;

    scoreElement.textContent =
        result.score + " / 100";


    // Update progress bar

    progressBar.style.width =
        result.score + "%";

    progressBar.className = result.riskLevel;


    // Clear old reasons

    reasonsElement.replaceChildren();


    // Display detection reasons

    result.reasons.forEach(reason => {

        const li = document.createElement("li");

        li.textContent = reason;

        reasonsElement.appendChild(li);

    });

});


// Clear button

clearBtn.addEventListener("click", function () {

    emailText.value = "";

    resultBox.classList.add("hidden");

    verdictElement.textContent = "";

    scoreElement.textContent = "";

    reasonsElement.replaceChildren();

    progressBar.style.width = "0%";

    progressBar.className = "";

});
