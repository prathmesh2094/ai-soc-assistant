from langchain_groq import ChatGroq
import math

from app.agent.llm import get_llm


# Test 1: Default initialization

llm = get_llm()

assert isinstance(llm, ChatGroq)

print("PASS: LLM initialized successfully")


# Test 2: Default temperature
# Test 2: Default temperature

assert math.isclose(
    llm.temperature,
    0.0,
    abs_tol=1e-7
)

print("PASS: Default temperature verified")


# Test 3: Custom configuration

custom_llm = get_llm(
    temperature=0.2
)

assert custom_llm.temperature == 0.2

print("PASS: Custom configuration verified")


# Test 4: Independent instances

assert llm is not custom_llm

print("PASS: Independent LLM instances created")


# Test 5: Model selection

print("Configured model:", llm.model_name)

assert llm.model_name

print("PASS: Model configuration verified")


print("\nAll 5 LLM configuration tests passed!")