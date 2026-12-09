from  fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI()

class employee(BaseModel):
    emp_id:str
    name:str
    position : str


@app.get("/")
def employee_info():
    return f'server is running'

@app.post("/hire",response_model = employee)
def hire_employee(detail:employee):
   return detail


